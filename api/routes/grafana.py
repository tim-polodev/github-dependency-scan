"""
api.routes.grafana — Flat JSON endpoints designed for Grafana Infinity datasource.
"""
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional, Set

from fastapi import APIRouter, HTTPException, Query

from api.database import db

logger = logging.getLogger(__name__)
router = APIRouter()

_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "UNSPECIFIED": 0}


def _parse_iso_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception:
        return None


def _compute_duration(start_val: Any, end_val: Any, explicit: Any = None) -> float:
    if isinstance(explicit, (int, float)) and explicit > 0:
        return round(float(explicit), 1)
    s_dt = _parse_iso_dt(start_val)
    e_dt = _parse_iso_dt(end_val)
    if s_dt and e_dt:
        return round(max(0.0, (e_dt - s_dt).total_seconds()), 1)
    return 0.0


def _parse_filter_set(raw: Optional[str]) -> Optional[Set[str]]:
    """Parse Grafana multi-value query params (ignoring empty, 'All', '$__all')."""
    if not raw:
        return None
    parts = [p.strip() for p in str(raw).split(",") if p.strip()]
    if not parts:
        return None
    if any(p.lower() in ("all", "$__all", "*") for p in parts):
        return None
    return set(parts)


def _date_query(from_dt: Optional[str], to_dt: Optional[str], field: str = "timestamp") -> Dict[str, Any]:
    cond: Dict[str, Any] = {}
    if from_dt:
        cond["$gte"] = str(from_dt)
    if to_dt:
        # Handle date-only YYYY-MM-DD bounds inclusively
        to_str = str(to_dt)
        if len(to_str) == 10:
            to_str = to_str + "T23:59:59.999999Z"
        cond["$lte"] = to_str
    return {field: cond} if cond else {}


def _latest_scans_by_repo(include_findings: bool = False) -> List[Dict[str, Any]]:
    col = db.get_collection("scan_results")
    group_doc: Dict[str, Any] = {
        "_id": "$repo_name",
        "timestamp": {"$first": "$timestamp"},
        "total_vulnerabilities": {"$first": "$total_vulnerabilities"},
        "severity_breakdown": {"$first": "$severity_breakdown"},
        "remediation": {"$first": "$remediation"},
    }
    if include_findings:
        group_doc["findings"] = {"$first": "$findings"}

    pipeline = [
        {"$sort": {"timestamp": -1}},
        {"$group": group_doc},
    ]
    return list(col.aggregate(pipeline))


def _latest_ai_by_repo() -> Dict[str, Dict[str, Any]]:
    col = db.get_collection("ai_remediations")
    pipeline = [
        {"$sort": {"timestamp": -1}},
        {
            "$group": {
                "_id": "$repo_name",
                "status": {"$first": "$status"},
                "total_tokens": {"$first": "$total_tokens"},
                "timestamp": {"$first": "$timestamp"},
                "pr_url": {"$first": "$pr_url"},
            }
        },
    ]
    return {doc["_id"]: doc for doc in col.aggregate(pipeline) if doc.get("_id")}


def _gate_state(gates: Any, key: str) -> str:
    if not isinstance(gates, dict) or key not in gates or not isinstance(gates[key], dict):
        return "N/A"
    return "PASS" if gates[key].get("passed") else "FAIL"


@router.get("/overview")
async def grafana_overview() -> Dict[str, Any]:
    """Current security posture, AI remediation stats, and last scan metadata."""
    try:
        latest_repos = _latest_scans_by_repo(include_findings=False)
        tracked_repos = len(latest_repos)
        vulnerable_repos = 0
        open_critical = 0
        open_high = 0
        open_medium = 0
        open_low = 0
        open_total = 0

        for doc in latest_repos:
            sb = doc.get("severity_breakdown") or {}
            total = int(doc.get("total_vulnerabilities") or 0)
            if total > 0:
                vulnerable_repos += 1
            open_critical += int(sb.get("CRITICAL") or 0)
            open_high += int(sb.get("HIGH") or 0)
            open_medium += int(sb.get("MEDIUM") or 0)
            open_low += int(sb.get("LOW") or 0)
            open_total += total

        ai_col = db.get_collection("ai_remediations")
        ai_docs = list(ai_col.find({}, {"_id": 0, "status": 1, "total_tokens": 1}))
        ai_runs_total = len(ai_docs)
        ai_pass_count = sum(1 for d in ai_docs if d.get("status") == "PASS")
        ai_fail_count = ai_runs_total - ai_pass_count
        ai_pass_rate_pct = round((ai_pass_count / ai_runs_total) * 100.0, 1) if ai_runs_total else 0.0
        ai_total_tokens = sum(int(d.get("total_tokens") or 0) for d in ai_docs)

        exec_col = db.get_collection("execution_logs")
        latest_exec = exec_col.find_one(
            {},
            {"_id": 0, "start_time": 1, "end_time": 1, "status": 1},
            sort=[("start_time", -1)],
        )

        return {
            "tracked_repos": tracked_repos,
            "vulnerable_repos": vulnerable_repos,
            "open_critical": open_critical,
            "open_high": open_high,
            "open_medium": open_medium,
            "open_low": open_low,
            "open_total": open_total,
            "ai_runs_total": ai_runs_total,
            "ai_pass_count": ai_pass_count,
            "ai_fail_count": ai_fail_count,
            "ai_pass_rate_pct": ai_pass_rate_pct,
            "ai_total_tokens": ai_total_tokens,
            "last_scan_time": str((latest_exec or {}).get("end_time") or (latest_exec or {}).get("start_time") or ""),
            "last_job_status": str((latest_exec or {}).get("status") or "UNKNOWN"),
        }
    except Exception as e:
        logger.error(f"Error building Grafana overview: {e}")
        raise HTTPException(status_code=500, detail="Failed to build overview")


@router.get("/trends")
async def grafana_trends(
    from_dt: Optional[str] = Query(None, alias="from"),
    to_dt: Optional[str] = Query(None, alias="to"),
) -> Dict[str, Any]:
    """Daily vulnerability trend using latest scan per (day, repo_name)."""
    try:
        col = db.get_collection("scan_results")
        query = _date_query(from_dt, to_dt, "timestamp")
        cursor = col.find(
            query,
            {
                "_id": 0,
                "repo_name": 1,
                "timestamp": 1,
                "total_vulnerabilities": 1,
                "severity_breakdown": 1,
            },
        ).sort("timestamp", 1)

        # Keep latest scan per (day, repo_name) to avoid intra-day double counting
        daily_repo_latest: Dict[tuple, Dict[str, Any]] = {}
        for doc in cursor:
            ts = str(doc.get("timestamp") or "")
            if len(ts) < 10:
                continue
            day = ts[:10]
            repo = doc.get("repo_name") or ""
            daily_repo_latest[(day, repo)] = doc

        buckets: Dict[str, Dict[str, Any]] = {}
        for (day, _repo), doc in daily_repo_latest.items():
            b = buckets.setdefault(
                day,
                {
                    "timestamp": f"{day}T00:00:00Z",
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "total": 0,
                    "vulnerable_repos": 0,
                },
            )
            sb = doc.get("severity_breakdown") or {}
            total = int(doc.get("total_vulnerabilities") or 0)
            b["critical"] += int(sb.get("CRITICAL") or 0)
            b["high"] += int(sb.get("HIGH") or 0)
            b["medium"] += int(sb.get("MEDIUM") or 0)
            b["low"] += int(sb.get("LOW") or 0)
            b["total"] += total
            if total > 0:
                b["vulnerable_repos"] += 1

        points = sorted(buckets.values(), key=lambda x: x["timestamp"])
        return {"points": points}
    except Exception as e:
        logger.error(f"Error building Grafana trends: {e}")
        raise HTTPException(status_code=500, detail="Failed to build trends")


@router.get("/repos")
async def grafana_repos(only_vulnerable: bool = Query(False)) -> Dict[str, Any]:
    """Latest posture per repository joined with latest AI remediation status."""
    try:
        latest_repos = _latest_scans_by_repo(include_findings=False)
        latest_ai = _latest_ai_by_repo()
        rows: List[Dict[str, Any]] = []

        for doc in latest_repos:
            repo_name = doc.get("_id") or ""
            sb = doc.get("severity_breakdown") or {}
            crit = int(sb.get("CRITICAL") or 0)
            high = int(sb.get("HIGH") or 0)
            med = int(sb.get("MEDIUM") or 0)
            low = int(sb.get("LOW") or 0)
            total = int(doc.get("total_vulnerabilities") or 0)
            if only_vulnerable and total == 0:
                continue

            rem = doc.get("remediation") or {}
            ai = latest_ai.get(repo_name) or {}
            pr_url = str(rem.get("pr_url") or ai.get("pr_url") or "")
            rows.append(
                {
                    "repo_name": repo_name,
                    "last_scan": str(doc.get("timestamp") or ""),
                    "critical": crit,
                    "high": high,
                    "medium": med,
                    "low": low,
                    "total": total,
                    "remediation_action": str(rem.get("action") or ""),
                    "pr_url": pr_url,
                    "ai_status": str(ai.get("status") or ""),
                    "ai_tokens": int(ai.get("total_tokens") or 0),
                    "ai_last_run": str(ai.get("timestamp") or ""),
                }
            )

        rows.sort(key=lambda r: (r["critical"], r["high"], r["total"]), reverse=True)
        return {"repos": rows}
    except Exception as e:
        logger.error(f"Error building Grafana repos: {e}")
        raise HTTPException(status_code=500, detail="Failed to build repo posture")


@router.get("/vulnerabilities")
async def grafana_vulnerabilities(
    repo: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    limit: int = Query(500, ge=1, le=2000),
) -> Dict[str, Any]:
    """Open findings from the latest scan per repository."""
    try:
        repo_filter = _parse_filter_set(repo)
        sev_filter_raw = _parse_filter_set(severity)
        sev_filter = {s.upper() for s in sev_filter_raw} if sev_filter_raw else None

        latest_repos = _latest_scans_by_repo(include_findings=True)
        vulns: List[Dict[str, Any]] = []

        for doc in latest_repos:
            repo_name = doc.get("_id") or ""
            if repo_filter and repo_name not in repo_filter:
                continue
            last_scan = str(doc.get("timestamp") or "")
            for f in doc.get("findings") or []:
                sev = str(f.get("severity") or "UNSPECIFIED").upper()
                if sev_filter and sev not in sev_filter:
                    continue
                vulns.append(
                    {
                        "repo_name": repo_name,
                        "severity": sev,
                        "cve": str(f.get("cve") or ""),
                        "cvssv3_score": float(f.get("cvssv3_score") or 0.0),
                        "dependency": str(f.get("dependency") or ""),
                        "description": str(f.get("description") or "")[:300],
                        "last_scan": last_scan,
                    }
                )

        vulns.sort(
            key=lambda v: (_SEVERITY_RANK.get(v["severity"], 0), v["cvssv3_score"]),
            reverse=True,
        )
        return {"vulnerabilities": vulns[:limit]}
    except Exception as e:
        logger.error(f"Error building Grafana vulnerabilities: {e}")
        raise HTTPException(status_code=500, detail="Failed to build vulnerabilities")


@router.get("/ai-remediations")
async def grafana_ai_remediations(
    from_dt: Optional[str] = Query(None, alias="from"),
    to_dt: Optional[str] = Query(None, alias="to"),
    repo: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=500),
) -> Dict[str, Any]:
    """Recent AI auto-remediation runs with gate status and token telemetry."""
    try:
        col = db.get_collection("ai_remediations")
        query = _date_query(from_dt, to_dt, "timestamp")
        repo_filter = _parse_filter_set(repo)
        if repo_filter:
            query["repo_name"] = {"$in": sorted(repo_filter)}

        docs = list(col.find(query, {"_id": 0}).sort("timestamp", -1).limit(limit))
        runs: List[Dict[str, Any]] = []
        for d in docs:
            gates = d.get("gates")
            in_tok = int(d.get("input_tokens") or 0)
            out_tok = int(d.get("output_tokens") or 0)
            total_tok = int(d.get("total_tokens") or (in_tok + out_tok))
            runs.append(
                {
                    "timestamp": str(d.get("timestamp") or ""),
                    "repo_name": str(d.get("repo_name") or ""),
                    "status": str(d.get("status") or "UNKNOWN"),
                    "model": str(d.get("model") or ""),
                    "fallback_used": bool(d.get("fallback_used", False)),
                    "retries": int(d.get("retries") or 0),
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "total_tokens": total_tok,
                    "max_tokens": int(d.get("max_tokens") or 0),
                    "duration_seconds": float(d.get("duration_seconds") or 0.0),
                    "gate_trivy": _gate_state(gates, "trivy_rescan"),
                    "gate_build": _gate_state(gates, "build_and_test"),
                    "gate_security": _gate_state(gates, "security_and_diff"),
                    "pr_url": str(d.get("pr_url") or ""),
                    "summary": str(d.get("summary") or "")[:400],
                    "failure_reason": str(d.get("failure_reason") or "")[:400],
                }
            )
        return {"runs": runs}
    except Exception as e:
        logger.error(f"Error building Grafana AI remediations: {e}")
        raise HTTPException(status_code=500, detail="Failed to build AI remediation runs")


@router.get("/ai-token-trends")
async def grafana_ai_token_trends(
    from_dt: Optional[str] = Query(None, alias="from"),
    to_dt: Optional[str] = Query(None, alias="to"),
) -> Dict[str, Any]:
    """Chronological AI token usage per remediation run."""
    try:
        col = db.get_collection("ai_remediations")
        query = _date_query(from_dt, to_dt, "timestamp")
        docs = list(
            col.find(
                query,
                {
                    "_id": 0,
                    "timestamp": 1,
                    "input_tokens": 1,
                    "output_tokens": 1,
                    "total_tokens": 1,
                    "repo_name": 1,
                    "status": 1,
                },
            ).sort("timestamp", 1)
        )
        points = []
        for d in docs:
            in_tok = int(d.get("input_tokens") or 0)
            out_tok = int(d.get("output_tokens") or 0)
            points.append(
                {
                    "timestamp": str(d.get("timestamp") or ""),
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "total_tokens": int(d.get("total_tokens") or (in_tok + out_tok)),
                    "repo_name": str(d.get("repo_name") or ""),
                    "status": str(d.get("status") or ""),
                }
            )
        return {"points": points}
    except Exception as e:
        logger.error(f"Error building Grafana AI token trends: {e}")
        raise HTTPException(status_code=500, detail="Failed to build AI token trends")


@router.get("/executions")
async def grafana_executions(limit: int = Query(30, ge=1, le=200)) -> Dict[str, Any]:
    """Recent scanner job execution history (excluding large raw log blobs)."""
    try:
        col = db.get_collection("execution_logs")
        docs = list(col.find({}, {"_id": 0, "logs": 0}).sort("start_time", -1).limit(limit))
        executions = []
        for d in docs:
            executions.append(
                {
                    "job_id": str(d.get("job_id") or ""),
                    "status": str(d.get("status") or "UNKNOWN"),
                    "start_time": str(d.get("start_time") or ""),
                    "end_time": str(d.get("end_time") or ""),
                    "duration_seconds": _compute_duration(
                        d.get("start_time"), d.get("end_time"), d.get("duration_seconds")
                    ),
                    "repos_scanned": int(d.get("repos_scanned") or 0),
                    "repos_vulnerable": int(d.get("repos_vulnerable") or 0),
                    "total_vulnerabilities": int(d.get("total_vulnerabilities") or 0),
                    "prs_created": int(d.get("prs_created") or 0),
                    "ai_jobs_spawned": int(d.get("ai_jobs_spawned") or 0),
                }
            )
        return {"executions": executions}
    except Exception as e:
        logger.error(f"Error building Grafana executions: {e}")
        raise HTTPException(status_code=500, detail="Failed to build executions")
