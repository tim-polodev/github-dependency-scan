"""
api.routes.repos — Centralized repo discovery, AI agent settings, AGENTS.md,
stage-by-stage scan logs, manual repo scans, and confirmed manual PR creation.
"""
import datetime
import logging
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse

from api.config import settings
from api.database import db
from api.models import (
    AISettingsOverride,
    AgentsMdPushRequest,
    AgentsMdUpdate,
    BatchScanRequest,
    ManualPrRequest,
    ManualScanRequest,
    RepoSettingsUpdate,
    SyncReposRequest,
)
from api.services import github_client, k8s_client

logger = logging.getLogger(__name__)
router = APIRouter()

_GLOBAL_DEFAULTS_ID = "ai_defaults"
_AI_FIELDS = (
    "ai_remediation_enabled",
    "ai_model",
    "ai_fallback_model",
    "ai_max_tokens",
    "ai_max_retries",
    "ai_job_timeout_seconds",
    "ai_job_memory_limit",
    "ai_job_node_max_old_space_mb",
    "ai_ignore_unfixed",
    "fix_breaking_changes",
    "severity_threshold",
)

_STAGE_DEFS = (
    ("clone", "Clone Repository", "scanner"),
    ("trivy_scan", "Trivy Scan", "scanner"),
    ("tier1_remediation", "Tier-1 Remediation", "scanner"),
    ("clone_repo", "AI Clone Repo", "ai"),
    ("ai_agent_loop", "AI Agent & Gates", "ai"),
    ("pr_publisher", "AI PR Publisher", "ai"),
)


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_repo_name(owner: str, repo: str) -> str:
    try:
        return github_client.validate_repo_name(owner, repo)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _env_ai_defaults() -> Dict[str, Any]:
    return {
        "ai_remediation_enabled": settings.AI_REMEDIATION_ENABLED,
        "ai_model": settings.AI_MODEL or "",
        "ai_fallback_model": settings.AI_FALLBACK_MODEL or "",
        "ai_max_tokens": settings.AI_MAX_TOKENS,
        "ai_max_retries": settings.AI_MAX_RETRIES,
        "ai_job_timeout_seconds": settings.AI_JOB_TIMEOUT_SECONDS,
        "ai_job_memory_limit": settings.AI_JOB_MEMORY_LIMIT,
        "ai_job_node_max_old_space_mb": settings.AI_JOB_NODE_MAX_OLD_SPACE_MB,
        "ai_ignore_unfixed": settings.AI_IGNORE_UNFIXED,
        "fix_breaking_changes": settings.FIX_BREAKING_CHANGES,
        "severity_threshold": settings.SEVERITY_THRESHOLD,
    }


def _load_global_defaults() -> Dict[str, Any]:
    defaults = _env_ai_defaults()
    try:
        col = db.get_collection("global_settings")
        doc = col.find_one({"_id": _GLOBAL_DEFAULTS_ID})
        if isinstance(doc, dict):
            saved = doc.get("ai_settings") or {}
            if isinstance(saved, dict):
                for key in _AI_FIELDS:
                    val = saved.get(key)
                    if val is not None and val != "":
                        defaults[key] = val
    except Exception as e:
        logger.warning(f"Failed to read global AI defaults from MongoDB: {e}")
    return defaults


def _merge_effective_settings(defaults: Dict[str, Any], overrides: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    effective = dict(defaults)
    for key in _AI_FIELDS:
        if isinstance(overrides, dict):
            val = overrides.get(key)
            if val is not None and val != "":
                effective[key] = val
    return effective


def _clean_ai_dict(model: AISettingsOverride) -> Dict[str, Any]:
    raw = model.model_dump()
    return {k: raw.get(k) for k in _AI_FIELDS if raw.get(k) is not None and raw.get(k) != ""}


def _latest_by_repo(collection_name: str, sort_field: str, extra_group: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    col = db.get_collection(collection_name)
    group_spec: Dict[str, Any] = {"_id": "$repo_name"}
    group_spec.update(extra_group)
    pipeline = [
        {"$sort": {sort_field: -1}},
        {"$group": group_spec},
    ]
    return {doc["_id"]: doc for doc in col.aggregate(pipeline) if doc.get("_id")}


def _update_local_job_status(job_name: str, status: str, error: str) -> None:
    try:
        col = db.get_collection("manual_jobs")
        col.update_one(
            {"job_name": job_name},
            {
                "$set": {
                    "status": status,
                    "error": error or "",
                    "updated_at": _utc_now_iso(),
                    "completed_at": _utc_now_iso(),
                }
            },
        )
    except Exception as e:
        logger.warning(f"Failed to update local manual job '{job_name}': {e}")


def _filter_repo_lines_from_execution_log(raw_logs: str, repo_name: str) -> str:
    if not raw_logs or not repo_name:
        return ""
    matched = [line for line in raw_logs.splitlines() if repo_name in line]
    return "\n".join(matched[-400:])


def _record_manual_job(
    repo_name: str,
    job_info: Dict[str, Any],
    trigger_mode: str,
    force_new_pr: bool,
    run_remediation: bool,
) -> Dict[str, Any]:
    now = _utc_now_iso()
    doc = {
        "job_name": job_info["job_name"],
        "repo_name": repo_name,
        "trigger_mode": trigger_mode,
        "force_new_pr": force_new_pr,
        "run_remediation": run_remediation,
        "execution_mode": job_info["execution_mode"],
        "namespace": job_info.get("namespace", ""),
        "status": "RUNNING" if job_info["execution_mode"] == "local" else "PENDING",
        "error": "",
        "created_at": now,
        "updated_at": now,
    }
    db.get_collection("manual_jobs").insert_one(doc)
    doc.pop("_id", None)
    return doc


def _count_latest_high_critical(repo_name: str) -> int:
    scan = db.get_collection("scan_results").find_one(
        {"repo_name": repo_name},
        {"findings": 1, "severity_breakdown": 1},
        sort=[("timestamp", -1)],
    )
    if not scan:
        return 0
    sb = scan.get("severity_breakdown") or {}
    if sb:
        return int(sb.get("CRITICAL") or 0) + int(sb.get("HIGH") or 0)
    return sum(
        1 for f in (scan.get("findings") or []) if str(f.get("severity") or "").upper() in ("HIGH", "CRITICAL")
    )


# ── Config & Global Defaults ──────────────────────────────────────────────────

@router.get("/repos/config")
async def get_repos_config() -> Dict[str, Any]:
    """Return GitHub discovery config summary, global AI defaults, models, and execution mode."""
    return {
        "github": github_client.get_github_config_summary(),
        "ai_defaults": _load_global_defaults(),
        "env_defaults": _env_ai_defaults(),
        "available_models": k8s_client.read_opencode_models(),
        "execution_mode": k8s_client.resolve_execution_mode(),
        "in_cluster": k8s_client.is_in_cluster(),
        "namespace": k8s_client.resolve_namespace() if k8s_client.is_in_cluster() else "",
    }


@router.put("/repos/defaults")
async def update_global_defaults(payload: AISettingsOverride) -> Dict[str, Any]:
    """Save centralized global AI default settings in MongoDB."""
    try:
        cleaned = _clean_ai_dict(payload)
        now = _utc_now_iso()
        col = db.get_collection("global_settings")
        col.update_one(
            {"_id": _GLOBAL_DEFAULTS_ID},
            {"$set": {"ai_settings": cleaned, "updated_at": now}},
            upsert=True,
        )
        return {
            "saved": cleaned,
            "ai_defaults": _load_global_defaults(),
            "updated_at": now,
        }
    except Exception as e:
        logger.error(f"Failed to save global AI defaults: {e}")
        raise HTTPException(status_code=500, detail="Failed to save global AI defaults")


_batch_lock = threading.Lock()
_batch_dispatcher_thread: Optional[threading.Thread] = None
_ACTIVE_BATCH_STATUSES = ("QUEUED", "RUNNING")
_TERMINAL_ITEM_STATUSES = ("SUCCEEDED", "FAILED", "CANCELLED")


def _compute_batch_counts(items: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"total": len(items), "queued": 0, "running": 0, "succeeded": 0, "failed": 0, "cancelled": 0}
    for item in items:
        st = (item.get("status") or "QUEUED").upper()
        if st == "QUEUED":
            counts["queued"] += 1
        elif st in ("PENDING", "RUNNING"):
            counts["running"] += 1
        elif st == "SUCCEEDED":
            counts["succeeded"] += 1
        elif st == "FAILED":
            counts["failed"] += 1
        elif st == "CANCELLED":
            counts["cancelled"] += 1
    return counts


def _derive_batch_status(items: List[Dict[str, Any]], cancel_requested: bool = False) -> str:
    counts = _compute_batch_counts(items)
    if counts["total"] == 0:
        return "COMPLETED"
    if counts["running"] > 0:
        return "RUNNING"
    if counts["queued"] > 0:
        return "CANCELLED" if cancel_requested else "QUEUED"
    if cancel_requested and counts["cancelled"] > 0 and counts["succeeded"] == 0 and counts["failed"] == 0:
        return "CANCELLED"
    if counts["failed"] == 0 and counts["cancelled"] == 0:
        return "COMPLETED"
    if counts["succeeded"] == 0 and counts["cancelled"] == 0:
        return "FAILED"
    if counts["succeeded"] == 0 and counts["failed"] == 0 and counts["cancelled"] > 0:
        return "CANCELLED"
    return "PARTIAL"


def _advance_scan_batch(batch_id: str) -> Optional[Dict[str, Any]]:
    """Reconcile running items and dispatch queued repos within live cluster headroom."""
    with _batch_lock:
        batches_col = db.get_collection("scan_batches")
        manual_col = db.get_collection("manual_jobs")
        batch = batches_col.find_one({"batch_id": batch_id}, {"_id": 0})
        if not batch:
            return None

        items: List[Dict[str, Any]] = list(batch.get("items") or [])
        changed = False
        now = _utc_now_iso()

        # 1. Reconcile running/pending items
        for item in items:
            if item.get("status") not in ("PENDING", "RUNNING"):
                continue
            job_name = item.get("job_name") or ""
            if not job_name:
                continue
            new_status = None
            new_error = ""
            if item.get("execution_mode") == "k8s" and k8s_client.is_in_cluster():
                live = k8s_client.get_job_status(job_name)
                if live:
                    new_status = live.get("status")
            else:
                mj = manual_col.find_one({"job_name": job_name}, {"status": 1, "error": 1})
                if mj:
                    new_status = mj.get("status")
                    new_error = mj.get("error") or ""

            if new_status and new_status != item.get("status"):
                item["status"] = new_status
                if new_error:
                    item["error"] = new_error
                item["updated_at"] = now
                if new_status in _TERMINAL_ITEM_STATUSES:
                    item["completed_at"] = now
                changed = True

        # 2. If cancel requested, mark queued items as CANCELLED
        cancel_requested = bool(batch.get("cancel_requested"))
        if cancel_requested:
            for item in items:
                if item.get("status") == "QUEUED":
                    item["status"] = "CANCELLED"
                    item["updated_at"] = now
                    item["completed_at"] = now
                    changed = True

        # 3. Dispatch next queued items up to available cluster slots & batch cap
        queued_items = [it for it in items if it.get("status") == "QUEUED"]
        last_reason = batch.get("last_dispatch_reason") or ""
        if queued_items and not cancel_requested:
            batch_running = sum(1 for it in items if it.get("status") in ("PENDING", "RUNNING"))
            local_active_scan = None
            if not k8s_client.is_in_cluster():
                local_active_scan = len(
                    list(manual_col.find({"status": "RUNNING"}, {"_id": 1}))
                )
            capacity = k8s_client.get_cluster_capacity_summary(
                active_scan_jobs=local_active_scan,
            )
            batch_cap = min(
                int(batch.get("max_parallel") or settings.MAX_CONCURRENT_SCAN_JOBS),
                settings.MAX_CONCURRENT_SCAN_JOBS,
            )
            batch_remaining = max(0, batch_cap - batch_running)
            slots = min(batch_remaining, int(capacity.get("available_scan_slots") or 0))
            last_reason = capacity.get("reason") or "ok"

            if slots > 0:
                for item in queued_items[:slots]:
                    try:
                        job_info = k8s_client.trigger_manual_scan_job(
                            repo_name=item["repo_name"],
                            force_new_pr=False,
                            run_remediation=bool(batch.get("run_remediation", True)),
                            on_local_complete=_update_local_job_status,
                            batch_id=batch_id,
                        )
                        _record_manual_job(
                            repo_name=item["repo_name"],
                            job_info=job_info,
                            trigger_mode="manual_batch",
                            force_new_pr=False,
                            run_remediation=bool(batch.get("run_remediation", True)),
                        )
                        item["job_name"] = job_info["job_name"]
                        item["execution_mode"] = job_info["execution_mode"]
                        item["status"] = "RUNNING" if job_info["execution_mode"] == "local" else "PENDING"
                        item["started_at"] = now
                        item["updated_at"] = now
                        changed = True
                    except Exception as e:
                        item["status"] = "FAILED"
                        item["error"] = k8s_client.redact_secrets(str(e))[:500]
                        item["updated_at"] = now
                        item["completed_at"] = now
                        changed = True

        counts = _compute_batch_counts(items)
        new_batch_status = _derive_batch_status(items, cancel_requested=cancel_requested)
        if changed or new_batch_status != batch.get("status") or last_reason != batch.get("last_dispatch_reason"):
            update_fields: Dict[str, Any] = {
                "items": items,
                "counts": counts,
                "status": new_batch_status,
                "last_dispatch_reason": last_reason,
                "updated_at": now,
            }
            if new_batch_status not in _ACTIVE_BATCH_STATUSES and not batch.get("completed_at"):
                update_fields["completed_at"] = now
            batches_col.update_one({"batch_id": batch_id}, {"$set": update_fields})
            batch.update(update_fields)

        return batch


def _batch_dispatcher_loop() -> None:
    poll = max(1, settings.BATCH_DISPATCH_POLL_SECONDS)
    while True:
        try:
            active_docs = list(
                db.get_collection("scan_batches").find(
                    {"status": {"$in": list(_ACTIVE_BATCH_STATUSES)}},
                    {"batch_id": 1},
                )
            )
            if not active_docs:
                return
            for doc in active_docs:
                bid = doc.get("batch_id")
                if bid:
                    _advance_scan_batch(bid)
        except Exception as e:
            logger.warning(f"Batch dispatcher loop error: {e}")
        time.sleep(poll)


def _ensure_batch_dispatcher_running() -> None:
    global _batch_dispatcher_thread
    if _batch_dispatcher_thread is not None and _batch_dispatcher_thread.is_alive():
        return
    t = threading.Thread(target=_batch_dispatcher_loop, name="scan-batch-dispatcher", daemon=True)
    _batch_dispatcher_thread = t
    t.start()


def _resolve_batch_repo_list(req: BatchScanRequest) -> List[str]:
    if req.scan_all:
        seen = set()
        repos_out: List[str] = []
        for doc in db.get_collection("repo_settings").find({}, {"repo_name": 1}):
            rn = doc.get("repo_name")
            if rn and rn not in seen:
                seen.add(rn)
                repos_out.append(rn)
        for doc in db.get_collection("scan_results").find({}, {"repo_name": 1}):
            rn = doc.get("repo_name")
            if rn and rn not in seen:
                seen.add(rn)
                repos_out.append(rn)
        return sorted(repos_out)

    cleaned: List[str] = []
    seen = set()
    for raw in req.repos or []:
        parts = str(raw or "").strip().split("/")
        if len(parts) != 2:
            raise HTTPException(status_code=400, detail=f"Invalid repository name: {raw!r}")
        validated = _safe_repo_name(parts[0], parts[1])
        if validated not in seen:
            seen.add(validated)
            cleaned.append(validated)
    return cleaned


@router.get("/repos/cluster-capacity")
async def get_cluster_capacity() -> Dict[str, Any]:
    """Return live hybrid cluster capacity, headroom, backpressure, and available parallel job slots."""
    local_active_scan = None
    if not k8s_client.is_in_cluster():
        try:
            local_active_scan = len(
                list(db.get_collection("manual_jobs").find({"status": "RUNNING"}, {"_id": 1}))
            )
        except Exception:
            local_active_scan = 0
    return k8s_client.get_cluster_capacity_summary(active_scan_jobs=local_active_scan)


@router.post("/repos/scan-batch", status_code=202)
async def create_scan_batch(payload: BatchScanRequest) -> Dict[str, Any]:
    """Queue a cluster-aware multi-repo parallel scan batch."""
    repo_names = _resolve_batch_repo_list(payload)
    if not repo_names:
        raise HTTPException(status_code=400, detail="No repositories selected for batch scan.")

    batch_id = f"batch_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    now = _utc_now_iso()
    items = [
        {
            "repo_name": rn,
            "status": "QUEUED",
            "job_name": "",
            "execution_mode": k8s_client.resolve_execution_mode(),
            "error": "",
            "updated_at": now,
        }
        for rn in repo_names
    ]
    max_parallel = min(
        int(payload.max_parallel or settings.MAX_CONCURRENT_SCAN_JOBS),
        settings.MAX_CONCURRENT_SCAN_JOBS,
    )
    batch_doc: Dict[str, Any] = {
        "batch_id": batch_id,
        "status": "QUEUED",
        "run_remediation": bool(payload.run_remediation),
        "max_parallel": max_parallel,
        "cancel_requested": False,
        "items": items,
        "counts": _compute_batch_counts(items),
        "last_dispatch_reason": "",
        "created_at": now,
        "updated_at": now,
    }
    db.get_collection("scan_batches").insert_one(batch_doc)
    batch_doc.pop("_id", None)

    # Immediately dispatch whatever fits current cluster capacity
    updated = _advance_scan_batch(batch_id) or batch_doc
    if updated.get("status") in _ACTIVE_BATCH_STATUSES:
        _ensure_batch_dispatcher_running()

    return {
        "message": f"Batch scan queued for {len(repo_names)} repository(ies).",
        "batch": updated,
    }


@router.get("/repos/scan-batches")
async def list_scan_batches(limit: int = Query(10, ge=1, le=50)) -> Dict[str, Any]:
    """List recent multi-repo scan batches."""
    cursor = (
        db.get_collection("scan_batches")
        .find({}, {"_id": 0})
        .sort("created_at", -1)
        .limit(limit)
    )
    batches = list(cursor)
    return {"batches": batches, "count": len(batches)}


@router.get("/repos/scan-batches/{batch_id}")
async def get_scan_batch(batch_id: str) -> Dict[str, Any]:
    """Return a single scan batch and advance reconciliation if active."""
    col = db.get_collection("scan_batches")
    doc = col.find_one({"batch_id": batch_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail=f"Scan batch '{batch_id}' not found.")
    if doc.get("status") in _ACTIVE_BATCH_STATUSES:
        advanced = _advance_scan_batch(batch_id)
        if advanced:
            doc = advanced
    return doc


@router.post("/repos/scan-batches/{batch_id}/cancel")
async def cancel_scan_batch(batch_id: str) -> Dict[str, Any]:
    """Cancel remaining queued repositories in a scan batch (running jobs finish cleanly)."""
    col = db.get_collection("scan_batches")
    doc = col.find_one({"batch_id": batch_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail=f"Scan batch '{batch_id}' not found.")
    col.update_one(
        {"batch_id": batch_id},
        {"$set": {"cancel_requested": True, "updated_at": _utc_now_iso()}},
    )
    updated = _advance_scan_batch(batch_id)
    return {"message": f"Cancelled remaining queued repos in batch '{batch_id}'.", "batch": updated}


# ── Discovery & Listing ───────────────────────────────────────────────────────

@router.post("/repos/sync")
async def sync_repositories(payload: Optional[SyncReposRequest] = None) -> Dict[str, Any]:
    """Scan GitHub using configured credentials/filters and upsert repos into repo_settings."""
    req = payload or SyncReposRequest()
    try:
        discovered = github_client.discover_repositories(
            github_user=req.github_user,
            github_org=req.github_org,
            github_repos=req.github_repos,
            skip_archived=req.skip_archived_repos,
            skip_forked=req.skip_forked_repos,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=str(e))

    now = _utc_now_iso()
    col = db.get_collection("repo_settings")
    for repo in discovered:
        repo_name = repo["repo_name"]
        col.update_one(
            {"repo_name": repo_name},
            {
                "$set": {
                    "repo_name": repo_name,
                    "default_branch": repo.get("default_branch", "main"),
                    "clone_url": repo.get("clone_url", ""),
                    "html_url": repo.get("html_url", ""),
                    "private": bool(repo.get("private", False)),
                    "archived": bool(repo.get("archived", False)),
                    "fork": bool(repo.get("fork", False)),
                    "language": repo.get("language") or "",
                    "owner_login": repo.get("owner_login") or "",
                    "pushed_at": repo.get("pushed_at") or "",
                    "synced_at": now,
                },
                "$setOnInsert": {
                    "ai_settings": {},
                    "agents_md": "",
                    "agents_md_updated_at": "",
                    "agents_md_github_sha": None,
                    "created_at": now,
                },
            },
            upsert=True,
        )

    return {
        "synced_count": len(discovered),
        "synced_at": now,
        "repos": discovered,
    }


def _reconcile_k8s_manual_jobs(latest_manual_by_repo: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Reconcile PENDING/RUNNING K8s manual_jobs against live Kubernetes Jobs in one API call."""
    empty: Dict[str, Dict[str, Any]] = {
        "by_name": {},
        "latest_ai_by_repo": {},
        "latest_manual_by_repo": {},
    }
    if not k8s_client.is_in_cluster():
        return empty

    k8s_jobs = k8s_client.list_dependency_check_jobs()
    by_name = k8s_jobs.get("by_name") or {}
    manual_col = db.get_collection("manual_jobs")
    scan_col = db.get_collection("scan_results")
    now = _utc_now_iso()
    now_dt = datetime.datetime.now(datetime.timezone.utc)

    for repo_name, manual in latest_manual_by_repo.items():
        if not manual:
            continue
        cur_status = manual.get("status") or ""
        if cur_status not in ("PENDING", "RUNNING"):
            continue
        if manual.get("execution_mode") != "k8s":
            continue
        job_name = manual.get("job_name") or ""
        if not job_name:
            continue

        new_status = None
        if job_name in by_name:
            live_status = by_name[job_name].get("status")
            if live_status and live_status != cur_status:
                new_status = live_status
        else:
            # Job no longer in K8s (TTL cleaned up) — infer from scan_results or age
            if scan_col.find_one({"job_name": job_name}, {"_id": 1}):
                new_status = "SUCCEEDED"
            else:
                created_raw = manual.get("created_at") or ""
                try:
                    created_dt = datetime.datetime.fromisoformat(str(created_raw).replace("Z", "+00:00"))
                    if (now_dt - created_dt).total_seconds() > 600:
                        new_status = "UNKNOWN"
                except Exception:
                    pass

        if new_status and new_status != cur_status:
            manual["status"] = new_status
            update_fields: Dict[str, Any] = {"status": new_status, "updated_at": now}
            if new_status in ("SUCCEEDED", "FAILED", "UNKNOWN"):
                update_fields["completed_at"] = now
            try:
                manual_col.update_one({"job_name": job_name}, {"$set": update_fields})
            except Exception as e:
                logger.warning(f"Failed to reconcile manual job '{job_name}' for {repo_name}: {e}")

    return k8s_jobs


@router.get("/repos")
async def list_repositories() -> Dict[str, Any]:
    """List synced repositories enriched with latest scan, AI run, and settings state."""
    try:
        defaults = _load_global_defaults()
        repo_col = db.get_collection("repo_settings")
        settings_docs = list(repo_col.find({}, {"_id": 0}))
        by_name: Dict[str, Dict[str, Any]] = {d["repo_name"]: d for d in settings_docs if d.get("repo_name")}

        latest_scans = _latest_by_repo(
            "scan_results",
            "timestamp",
            {
                "timestamp": {"$first": "$timestamp"},
                "total_vulnerabilities": {"$first": "$total_vulnerabilities"},
                "severity_breakdown": {"$first": "$severity_breakdown"},
                "remediation": {"$first": "$remediation"},
                "trigger_mode": {"$first": "$trigger_mode"},
            },
        )
        latest_ai = _latest_by_repo(
            "ai_remediations",
            "timestamp",
            {
                "timestamp": {"$first": "$timestamp"},
                "status": {"$first": "$status"},
                "model": {"$first": "$model"},
                "total_tokens": {"$first": "$total_tokens"},
                "pr_url": {"$first": "$pr_url"},
            },
        )
        latest_manual = _latest_by_repo(
            "manual_jobs",
            "created_at",
            {
                "job_name": {"$first": "$job_name"},
                "status": {"$first": "$status"},
                "trigger_mode": {"$first": "$trigger_mode"},
                "execution_mode": {"$first": "$execution_mode"},
                "created_at": {"$first": "$created_at"},
            },
        )

        k8s_jobs = _reconcile_k8s_manual_jobs(latest_manual)
        latest_k8s_ai_by_repo = k8s_jobs.get("latest_ai_by_repo") or {}

        all_names = sorted(set(by_name.keys()) | set(latest_scans.keys()))
        items: List[Dict[str, Any]] = []
        for name in all_names:
            cfg = by_name.get(name) or {}
            overrides = cfg.get("ai_settings") if isinstance(cfg.get("ai_settings"), dict) else {}
            effective = _merge_effective_settings(defaults, overrides)
            scan = latest_scans.get(name) or {}
            ai = latest_ai.get(name) or {}
            manual = latest_manual.get(name) or {}
            live_ai_job = latest_k8s_ai_by_repo.get(name)
            agents_md = str(cfg.get("agents_md") or "")
            sb = scan.get("severity_breakdown") or {}
            items.append({
                "repo_name": name,
                "synced": name in by_name,
                "default_branch": cfg.get("default_branch") or "main",
                "html_url": cfg.get("html_url") or f"https://github.com/{name}",
                "private": bool(cfg.get("private", False)),
                "language": cfg.get("language") or "",
                "synced_at": cfg.get("synced_at") or "",
                "has_overrides": bool(overrides),
                "has_agents_md": bool(agents_md.strip()),
                "agents_md_updated_at": cfg.get("agents_md_updated_at") or "",
                "effective_ai": {
                    "ai_remediation_enabled": bool(effective.get("ai_remediation_enabled")),
                    "ai_model": effective.get("ai_model") or "",
                    "severity_threshold": effective.get("severity_threshold") or "HIGH",
                    "enabled_source": "repo" if "ai_remediation_enabled" in overrides else "global",
                    "model_source": "repo" if "ai_model" in overrides else "global",
                },
                "latest_scan": {
                    "timestamp": scan.get("timestamp") or "",
                    "total_vulnerabilities": int(scan.get("total_vulnerabilities") or 0),
                    "severity_breakdown": {
                        "CRITICAL": int(sb.get("CRITICAL") or 0),
                        "HIGH": int(sb.get("HIGH") or 0),
                        "MEDIUM": int(sb.get("MEDIUM") or 0),
                        "LOW": int(sb.get("LOW") or 0),
                    },
                    "remediation": scan.get("remediation") or {},
                    "trigger_mode": scan.get("trigger_mode") or "",
                } if scan else None,
                "latest_ai": {
                    "timestamp": ai.get("timestamp") or "",
                    "status": ai.get("status") or "",
                    "model": ai.get("model") or "",
                    "total_tokens": int(ai.get("total_tokens") or 0),
                    "pr_url": ai.get("pr_url") or "",
                } if ai else None,
                "latest_manual_job": {
                    "job_name": manual.get("job_name") or "",
                    "status": manual.get("status") or "",
                    "trigger_mode": manual.get("trigger_mode") or "",
                    "created_at": manual.get("created_at") or "",
                } if manual else None,
                "active_ai_job": live_ai_job,
            })

        return {"repos": items, "count": len(items)}
    except Exception as e:
        logger.error(f"Failed to list repositories: {e}")
        raise HTTPException(status_code=500, detail="Failed to list repositories")


# ── Per-Repo Settings ─────────────────────────────────────────────────────────

@router.get("/repos/{owner}/{repo}/settings")
async def get_repo_settings(owner: str, repo: str) -> Dict[str, Any]:
    repo_name = _safe_repo_name(owner, repo)
    defaults = _load_global_defaults()
    doc = db.get_collection("repo_settings").find_one({"repo_name": repo_name}, {"_id": 0}) or {}
    overrides = doc.get("ai_settings") if isinstance(doc.get("ai_settings"), dict) else {}
    return {
        "repo_name": repo_name,
        "ai_settings": overrides,
        "global_defaults": defaults,
        "effective_settings": _merge_effective_settings(defaults, overrides),
        "has_agents_md": bool(str(doc.get("agents_md") or "").strip()),
        "agents_md_updated_at": doc.get("agents_md_updated_at") or "",
        "updated_at": doc.get("updated_at") or "",
    }


@router.put("/repos/{owner}/{repo}/settings")
async def update_repo_settings(owner: str, repo: str, payload: RepoSettingsUpdate) -> Dict[str, Any]:
    repo_name = _safe_repo_name(owner, repo)
    cleaned = _clean_ai_dict(payload.ai_settings)
    now = _utc_now_iso()
    update_fields: Dict[str, Any] = {
        "repo_name": repo_name,
        "ai_settings": cleaned,
        "updated_at": now,
    }
    if payload.agents_md is not None:
        update_fields["agents_md"] = payload.agents_md
        update_fields["agents_md_updated_at"] = now

    col = db.get_collection("repo_settings")
    col.update_one(
        {"repo_name": repo_name},
        {
            "$set": update_fields,
            "$setOnInsert": {"created_at": now, "default_branch": "main"},
        },
        upsert=True,
    )
    defaults = _load_global_defaults()
    return {
        "repo_name": repo_name,
        "ai_settings": cleaned,
        "effective_settings": _merge_effective_settings(defaults, cleaned),
        "updated_at": now,
    }


# ── AGENTS.md Management ──────────────────────────────────────────────────────

@router.get("/repos/{owner}/{repo}/agents-md")
async def get_agents_md(
    owner: str,
    repo: str,
    include_github: bool = Query(False),
) -> Dict[str, Any]:
    repo_name = _safe_repo_name(owner, repo)
    doc = db.get_collection("repo_settings").find_one({"repo_name": repo_name}, {"_id": 0}) or {}
    response: Dict[str, Any] = {
        "repo_name": repo_name,
        "content": str(doc.get("agents_md") or ""),
        "updated_at": doc.get("agents_md_updated_at") or "",
        "github_sha": doc.get("agents_md_github_sha"),
    }
    if include_github:
        try:
            response["github"] = github_client.get_agents_md_from_github(repo_name)
        except RuntimeError as e:
            raise HTTPException(status_code=502, detail=str(e))
    return response


@router.put("/repos/{owner}/{repo}/agents-md")
async def save_agents_md(owner: str, repo: str, payload: AgentsMdUpdate) -> Dict[str, Any]:
    repo_name = _safe_repo_name(owner, repo)
    now = _utc_now_iso()
    db.get_collection("repo_settings").update_one(
        {"repo_name": repo_name},
        {
            "$set": {
                "repo_name": repo_name,
                "agents_md": payload.content,
                "agents_md_updated_at": now,
            },
            "$setOnInsert": {"created_at": now, "ai_settings": {}, "default_branch": "main"},
        },
        upsert=True,
    )
    return {
        "repo_name": repo_name,
        "content": payload.content,
        "updated_at": now,
    }


@router.post("/repos/{owner}/{repo}/agents-md/push")
async def push_agents_md(owner: str, repo: str, payload: AgentsMdPushRequest) -> Dict[str, Any]:
    repo_name = _safe_repo_name(owner, repo)
    col = db.get_collection("repo_settings")
    doc = col.find_one({"repo_name": repo_name}, {"_id": 0}) or {}
    content = payload.content if payload.content is not None else str(doc.get("agents_md") or "")
    if not content.strip():
        raise HTTPException(status_code=400, detail="AGENTS.md content is empty.")

    try:
        gh_result = github_client.push_agents_md_to_github(
            repo_name=repo_name,
            content=content,
            branch=payload.branch,
            commit_message=payload.commit_message,
            create_pr=payload.create_pr,
        )
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=str(e))

    now = _utc_now_iso()
    col.update_one(
        {"repo_name": repo_name},
        {
            "$set": {
                "repo_name": repo_name,
                "agents_md": content,
                "agents_md_updated_at": now,
                "agents_md_github_sha": gh_result.get("sha"),
            },
            "$setOnInsert": {"created_at": now, "ai_settings": {}, "default_branch": gh_result.get("base_branch", "main")},
        },
        upsert=True,
    )
    return {**gh_result, "updated_at": now}


# ── Stage Logs ────────────────────────────────────────────────────────────────

@router.get("/repos/{owner}/{repo}/logs")
async def get_repo_stage_logs(
    owner: str,
    repo: str,
    live: bool = Query(False),
) -> Dict[str, Any]:
    repo_name = _safe_repo_name(owner, repo)
    scan_doc = db.get_collection("scan_results").find_one(
        {"repo_name": repo_name},
        sort=[("timestamp", -1)],
    )
    ai_doc = db.get_collection("ai_remediations").find_one(
        {"repo_name": repo_name},
        sort=[("timestamp", -1)],
    )
    manual_doc = db.get_collection("manual_jobs").find_one(
        {"repo_name": repo_name},
        sort=[("created_at", -1)],
    )

    scan_stage_logs = (scan_doc or {}).get("stage_logs") or {}
    ai_stage_logs = (ai_doc or {}).get("stage_logs") or {}

    k8s_jobs = k8s_client.find_latest_k8s_jobs_for_repo(repo_name) if k8s_client.is_in_cluster() else {}
    live_scanner_log: Optional[str] = None
    live_scanner_status: Optional[Dict[str, Any]] = None
    scanner_job_name = (
        (k8s_jobs.get("manual_scanner") or {}).get("job_name")
        or (manual_doc or {}).get("job_name")
        or (scan_doc or {}).get("job_name")
        or ""
    )
    if k8s_client.is_in_cluster() and scanner_job_name and (live or not scan_stage_logs):
        live_scanner_status = k8s_client.get_job_status(scanner_job_name)
        live_scanner_log = k8s_client.get_job_container_logs(scanner_job_name, "scanner")

    ai_job_name = (
        (k8s_jobs.get("ai_remediator") or {}).get("job_name")
        or (ai_doc or {}).get("job_name")
        or ((scan_doc or {}).get("remediation") or {}).get("job_name")
        or ""
    )
    live_ai_status: Optional[Dict[str, Any]] = None
    if k8s_client.is_in_cluster() and ai_job_name and (live or not ai_stage_logs):
        live_ai_status = k8s_client.get_job_status(ai_job_name)

    legacy_exec_log = ""
    if not scan_stage_logs and not live_scanner_log:
        exec_cursor = (
            db.get_collection("execution_logs")
            .find({}, {"logs": 1, "start_time": 1})
            .sort("start_time", -1)
            .limit(10)
        )
        for exec_doc in exec_cursor:
            matched = _filter_repo_lines_from_execution_log(exec_doc.get("logs") or "", repo_name)
            if matched:
                legacy_exec_log = matched
                break

    stages: List[Dict[str, Any]] = []
    for key, label, group in _STAGE_DEFS:
        if group == "scanner":
            stored = scan_stage_logs.get(key)
            if isinstance(stored, dict):
                entry = {
                    "key": key,
                    "label": label,
                    "group": group,
                    "status": stored.get("status") or "UNKNOWN",
                    "started_at": stored.get("started_at") or "",
                    "ended_at": stored.get("ended_at") or "",
                    "logs": k8s_client.redact_secrets(stored.get("logs") or ""),
                    "source": "mongodb",
                }
            elif live_scanner_log and key == "trivy_scan":
                c_status = ((live_scanner_status or {}).get("containers") or {}).get("scanner")
                entry = {
                    "key": key,
                    "label": label,
                    "group": group,
                    "status": c_status or (live_scanner_status or {}).get("status") or "RUNNING",
                    "started_at": (live_scanner_status or {}).get("start_time") or "",
                    "ended_at": (live_scanner_status or {}).get("completion_time") or "",
                    "logs": live_scanner_log,
                    "source": "k8s_live",
                }
            elif legacy_exec_log and key == "trivy_scan":
                entry = {
                    "key": key,
                    "label": label,
                    "group": group,
                    "status": "LEGACY",
                    "started_at": "",
                    "ended_at": "",
                    "logs": k8s_client.redact_secrets(legacy_exec_log),
                    "source": "execution_logs_fallback",
                }
            else:
                entry = {
                    "key": key,
                    "label": label,
                    "group": group,
                    "status": "NOT_RUN",
                    "started_at": "",
                    "ended_at": "",
                    "logs": "",
                    "source": "none",
                }
        else:
            stored = ai_stage_logs.get(key)
            container_name = key.replace("_", "-")
            live_log = None
            if k8s_client.is_in_cluster() and ai_job_name and (live or not isinstance(stored, dict)):
                live_log = k8s_client.get_job_container_logs(ai_job_name, container_name)

            if live and live_log:
                c_status = ((live_ai_status or {}).get("containers") or {}).get(container_name)
                entry = {
                    "key": key,
                    "label": label,
                    "group": group,
                    "status": c_status or (live_ai_status or {}).get("status") or "RUNNING",
                    "started_at": (live_ai_status or {}).get("start_time") or "",
                    "ended_at": (live_ai_status or {}).get("completion_time") or "",
                    "logs": live_log,
                    "source": "k8s_live",
                }
            elif isinstance(stored, dict):
                entry = {
                    "key": key,
                    "label": label,
                    "group": group,
                    "status": stored.get("status") or "UNKNOWN",
                    "started_at": stored.get("started_at") or "",
                    "ended_at": stored.get("ended_at") or "",
                    "logs": k8s_client.redact_secrets(stored.get("logs") or ""),
                    "source": "mongodb",
                }
            elif live_log:
                c_status = ((live_ai_status or {}).get("containers") or {}).get(container_name)
                entry = {
                    "key": key,
                    "label": label,
                    "group": group,
                    "status": c_status or (live_ai_status or {}).get("status") or "RUNNING",
                    "started_at": (live_ai_status or {}).get("start_time") or "",
                    "ended_at": (live_ai_status or {}).get("completion_time") or "",
                    "logs": live_log,
                    "source": "k8s_live",
                }
            else:
                entry = {
                    "key": key,
                    "label": label,
                    "group": group,
                    "status": "NOT_RUN",
                    "started_at": "",
                    "ended_at": "",
                    "logs": "",
                    "source": "none",
                }
        stages.append(entry)

    return {
        "repo_name": repo_name,
        "stages": stages,
        "last_scan": {
            "timestamp": (scan_doc or {}).get("timestamp") or "",
            "total_vulnerabilities": int((scan_doc or {}).get("total_vulnerabilities") or 0),
            "severity_breakdown": (scan_doc or {}).get("severity_breakdown") or {},
            "remediation": (scan_doc or {}).get("remediation") or {},
            "trigger_mode": (scan_doc or {}).get("trigger_mode") or "",
            "job_name": (scan_doc or {}).get("job_name") or "",
        } if scan_doc else None,
        "last_ai_run": {
            "timestamp": (ai_doc or {}).get("timestamp") or "",
            "job_name": (ai_doc or {}).get("job_name") or "",
            "status": (ai_doc or {}).get("status") or "",
            "model": (ai_doc or {}).get("model") or "",
            "fallback_used": bool((ai_doc or {}).get("fallback_used", False)),
            "retries": int((ai_doc or {}).get("retries") or 0),
            "input_tokens": int((ai_doc or {}).get("input_tokens") or 0),
            "output_tokens": int((ai_doc or {}).get("output_tokens") or 0),
            "total_tokens": int((ai_doc or {}).get("total_tokens") or 0),
            "max_tokens": int((ai_doc or {}).get("max_tokens") or 0),
            "gates": (ai_doc or {}).get("gates") or {},
            "pr_url": (ai_doc or {}).get("pr_url") or "",
            "failure_reason": (ai_doc or {}).get("failure_reason") or "",
        } if ai_doc else None,
        "active_scanner_job": live_scanner_status,
        "active_ai_job": live_ai_status,
        "execution_mode": k8s_client.resolve_execution_mode(),
    }


# ── Manual Scan & Confirmed Manual PR Creation ────────────────────────────────

@router.post("/repos/{owner}/{repo}/scan", status_code=202)
async def trigger_manual_scan(
    owner: str,
    repo: str,
    payload: Optional[ManualScanRequest] = None,
) -> Dict[str, Any]:
    repo_name = _safe_repo_name(owner, repo)
    req = payload or ManualScanRequest()
    try:
        job_info = k8s_client.trigger_manual_scan_job(
            repo_name=repo_name,
            force_new_pr=False,
            run_remediation=req.run_remediation,
            on_local_complete=_update_local_job_status,
        )
    except RuntimeError as e:
        raise HTTPException(status_code=503, detail=str(e))

    job_doc = _record_manual_job(
        repo_name=repo_name,
        job_info=job_info,
        trigger_mode="manual_scan",
        force_new_pr=False,
        run_remediation=req.run_remediation,
    )
    return {"message": f"Manual scan triggered for {repo_name}.", "job": job_doc}


@router.get("/repos/{owner}/{repo}/pr-check")
async def pr_preflight_check(owner: str, repo: str) -> Dict[str, Any]:
    """Check GitHub for existing open remediation PRs before creating a new manual PR."""
    repo_name = _safe_repo_name(owner, repo)
    doc = db.get_collection("repo_settings").find_one({"repo_name": repo_name}, {"_id": 0}) or {}
    default_branch = doc.get("default_branch") or "main"

    try:
        existing_prs = github_client.list_open_remediation_prs(repo_name, base_branch=default_branch)
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=str(e))

    manual_col = db.get_collection("manual_jobs")
    manual_doc = manual_col.find_one(
        {"repo_name": repo_name},
        {"_id": 0},
        sort=[("created_at", -1)],
    )
    if (
        manual_doc
        and manual_doc.get("execution_mode") == "k8s"
        and manual_doc.get("status") in ("PENDING", "RUNNING")
        and k8s_client.is_in_cluster()
    ):
        live_status = k8s_client.get_job_status(manual_doc["job_name"])
        if live_status and live_status["status"] != manual_doc.get("status"):
            manual_doc["status"] = live_status["status"]
            manual_col.update_one(
                {"job_name": manual_doc["job_name"]},
                {"$set": {"status": live_status["status"], "updated_at": _utc_now_iso()}},
            )

    active_job = None
    if manual_doc and manual_doc.get("status") in ("PENDING", "RUNNING"):
        active_job = manual_doc
    elif k8s_client.is_in_cluster():
        k8s_repo_jobs = k8s_client.find_latest_k8s_jobs_for_repo(repo_name)
        ai_job = k8s_repo_jobs.get("ai_remediator")
        if ai_job and ai_job.get("status") in ("PENDING", "RUNNING"):
            active_job = ai_job

    return {
        "repo_name": repo_name,
        "default_branch": default_branch,
        "has_existing_pr": len(existing_prs) > 0,
        "existing_prs": existing_prs,
        "high_critical_count": _count_latest_high_critical(repo_name),
        "active_job": active_job,
    }


@router.post("/repos/{owner}/{repo}/create-pr", status_code=202)
async def create_manual_pr(
    owner: str,
    repo: str,
    payload: Optional[ManualPrRequest] = None,
):
    """Run full 2-Tier remediation bypassing duplicate-PR skip (requires confirmation if PR exists)."""
    repo_name = _safe_repo_name(owner, repo)
    req = payload or ManualPrRequest()
    doc = db.get_collection("repo_settings").find_one({"repo_name": repo_name}, {"_id": 0}) or {}
    default_branch = doc.get("default_branch") or "main"

    try:
        existing_prs = github_client.list_open_remediation_prs(repo_name, base_branch=default_branch)
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=str(e))

    if existing_prs and not req.confirm_duplicate:
        return JSONResponse(
            status_code=409,
            content={
                "message": (
                    f"{repo_name} already has {len(existing_prs)} open remediation PR(s). "
                    "User confirmation is required to create a new PR."
                ),
                "requires_confirmation": True,
                "existing_prs": existing_prs,
            },
        )

    try:
        job_info = k8s_client.trigger_manual_scan_job(
            repo_name=repo_name,
            force_new_pr=True,
            run_remediation=True,
            on_local_complete=_update_local_job_status,
        )
    except RuntimeError as e:
        raise HTTPException(status_code=503, detail=str(e))

    job_doc = _record_manual_job(
        repo_name=repo_name,
        job_info=job_info,
        trigger_mode="manual_pr",
        force_new_pr=True,
        run_remediation=True,
    )
    return {
        "message": f"Manual PR remediation job triggered for {repo_name}.",
        "job": job_doc,
        "bypassed_existing_prs": len(existing_prs),
    }


@router.get("/repos/{owner}/{repo}/jobs/latest")
async def get_latest_repo_jobs(owner: str, repo: str) -> Dict[str, Any]:
    repo_name = _safe_repo_name(owner, repo)
    manual_col = db.get_collection("manual_jobs")
    manual_doc = manual_col.find_one({"repo_name": repo_name}, {"_id": 0}, sort=[("created_at", -1)])

    if manual_doc and manual_doc.get("execution_mode") == "k8s" and k8s_client.is_in_cluster():
        live_status = k8s_client.get_job_status(manual_doc["job_name"])
        if live_status and live_status["status"] != manual_doc.get("status"):
            manual_doc["status"] = live_status["status"]
            manual_doc["pod_phase"] = live_status.get("pod_phase", "")
            manual_doc["containers"] = live_status.get("containers", {})
            manual_col.update_one(
                {"job_name": manual_doc["job_name"]},
                {"$set": {"status": live_status["status"], "updated_at": _utc_now_iso()}},
            )

    ai_doc = db.get_collection("ai_remediations").find_one(
        {"repo_name": repo_name},
        {"_id": 0, "stage_logs": 0},
        sort=[("timestamp", -1)],
    )
    k8s_jobs = k8s_client.find_latest_k8s_jobs_for_repo(repo_name) if k8s_client.is_in_cluster() else {}

    return {
        "repo_name": repo_name,
        "manual_job": manual_doc,
        "latest_ai_run": ai_doc,
        "k8s_jobs": k8s_jobs,
    }
