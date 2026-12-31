import asyncio
import copy
import os

import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse

os.environ.setdefault("GITHUB_TOKEN", "ghp_test_token_1234567890")

from api import database
from api.config import settings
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
from api.routes import repos as repos_route
from api.services import github_client, k8s_client


class FakeCursor(list):
    def sort(self, key, direction=1):
        return FakeCursor(sorted(self, key=lambda d: str(d.get(key) or ""), reverse=(direction < 0)))

    def limit(self, n):
        return FakeCursor(self[:n])


class FakeCollection:
    def __init__(self, docs=None):
        self.docs = [copy.deepcopy(d) for d in (docs or [])]

    def _match(self, doc, query):
        for k, v in (query or {}).items():
            val = doc.get(k)
            if isinstance(v, dict):
                if "$gte" in v and str(val or "") < str(v["$gte"]):
                    return False
                if "$lte" in v and str(val or "") > str(v["$lte"]):
                    return False
            elif val != v:
                return False
        return True

    def find(self, query=None, projection=None):
        return FakeCursor([copy.deepcopy(d) for d in self.docs if self._match(d, query)])

    def find_one(self, query=None, projection=None, sort=None):
        items = list(self.find(query, projection))
        if sort:
            key, direction = sort[0]
            items.sort(key=lambda d: str(d.get(key) or ""), reverse=(direction < 0))
        return items[0] if items else None

    def insert_one(self, doc):
        self.docs.append(copy.deepcopy(doc))

    def update_one(self, query, update, upsert=False):
        target = None
        for doc in self.docs:
            if self._match(doc, query):
                target = doc
                break
        if target is None:
            if not upsert:
                return
            target = dict(query)
            if "$setOnInsert" in update:
                for k, v in update["$setOnInsert"].items():
                    target.setdefault(k, copy.deepcopy(v))
            self.docs.append(target)
        if "$set" in update:
            for k, v in update["$set"].items():
                target[k] = copy.deepcopy(v)

    def aggregate(self, pipeline):
        docs = [copy.deepcopy(d) for d in self.docs]
        for stage in pipeline:
            if "$sort" in stage:
                for key, direction in reversed(list(stage["$sort"].items())):
                    docs.sort(key=lambda d: str(d.get(key) or ""), reverse=(direction < 0))
            elif "$group" in stage:
                spec = stage["$group"]
                group_field = spec["_id"].lstrip("$")
                grouped = {}
                for doc in docs:
                    gk = doc.get(group_field)
                    if gk not in grouped:
                        out = {"_id": gk}
                        for out_k, expr in spec.items():
                            if out_k == "_id":
                                continue
                            if isinstance(expr, dict) and "$first" in expr:
                                out[out_k] = doc.get(expr["$first"].lstrip("$"))
                        grouped[gk] = out
                docs = list(grouped.values())
        return docs


def _setup_fake_db(monkeypatch, initial=None):
    cols = {
        "global_settings": FakeCollection(),
        "repo_settings": FakeCollection(),
        "scan_results": FakeCollection(),
        "ai_remediations": FakeCollection(),
        "execution_logs": FakeCollection(),
        "manual_jobs": FakeCollection(),
    }
    for name, docs in (initial or {}).items():
        cols[name] = FakeCollection(docs)

    class FakeDB:
        def get_collection(self, name):
            return cols.setdefault(name, FakeCollection())

    monkeypatch.setattr(database, "db", FakeDB())
    monkeypatch.setattr(repos_route, "db", FakeDB())
    return cols


def test_sync_repos_preserves_existing_settings_and_agents_md(monkeypatch):
    cols = _setup_fake_db(
        monkeypatch,
        {
            "repo_settings": [
                {
                    "repo_name": "org/app",
                    "default_branch": "main",
                    "ai_settings": {"ai_model": "custom/model-a", "ai_remediation_enabled": True},
                    "agents_md": "# Custom instructions",
                }
            ]
        },
    )
    monkeypatch.setattr(
        github_client,
        "discover_repositories",
        lambda **kwargs: [
            {
                "repo_name": "org/app",
                "default_branch": "develop",
                "clone_url": "https://github.com/org/app.git",
                "html_url": "https://github.com/org/app",
                "private": True,
                "archived": False,
                "fork": False,
                "language": "Python",
                "owner_login": "org",
                "pushed_at": "2026-12-30T00:00:00Z",
            },
            {
                "repo_name": "org/new",
                "default_branch": "main",
                "clone_url": "https://github.com/org/new.git",
                "html_url": "https://github.com/org/new",
                "private": False,
                "archived": False,
                "fork": False,
                "language": "JavaScript",
                "owner_login": "org",
                "pushed_at": "2026-12-30T00:00:00Z",
            },
        ],
    )

    res = asyncio.run(repos_route.sync_repositories(SyncReposRequest()))
    assert res["synced_count"] == 2
    app_doc = cols["repo_settings"].find_one({"repo_name": "org/app"})
    assert app_doc["default_branch"] == "develop"
    assert app_doc["ai_settings"]["ai_model"] == "custom/model-a"
    assert app_doc["agents_md"] == "# Custom instructions"

    new_doc = cols["repo_settings"].find_one({"repo_name": "org/new"})
    assert new_doc["ai_settings"] == {}
    assert new_doc["agents_md"] == ""


def test_global_defaults_and_per_repo_settings_inheritance(monkeypatch):
    _setup_fake_db(monkeypatch)
    asyncio.run(
        repos_route.update_global_defaults(
            AISettingsOverride(ai_remediation_enabled=True, ai_model="prov/global-m", ai_max_tokens=300000)
        )
    )
    asyncio.run(
        repos_route.update_repo_settings(
            "org",
            "api",
            RepoSettingsUpdate(
                ai_settings=AISettingsOverride(ai_model="prov/repo-m", ai_job_memory_limit="4Gi")
            ),
        )
    )

    fetched = asyncio.run(repos_route.get_repo_settings("org", "api"))
    assert fetched["effective_settings"]["ai_remediation_enabled"] is True
    assert fetched["effective_settings"]["ai_model"] == "prov/repo-m"
    assert fetched["effective_settings"]["ai_max_tokens"] == 300000
    assert fetched["effective_settings"]["ai_job_memory_limit"] == "4Gi"

    with pytest.raises(ValueError):
        AISettingsOverride(ai_job_memory_limit="invalid")


def test_agents_md_save_and_push(monkeypatch):
    cols = _setup_fake_db(monkeypatch)
    saved = asyncio.run(repos_route.save_agents_md("org", "api", AgentsMdUpdate(content="# Rules\n- Run pytest")))
    assert saved["content"] == "# Rules\n- Run pytest"

    captured = {}

    def fake_push(repo_name, content, branch=None, commit_message=None, create_pr=False):
        captured.update(
            {"repo_name": repo_name, "content": content, "branch": branch, "create_pr": create_pr}
        )
        return {
            "repo_name": repo_name,
            "branch": "dependency-check/agents-md-20261231",
            "base_branch": "main",
            "sha": "abc123def456",
            "html_url": "https://github.com/org/api/blob/main/AGENTS.md",
            "commit_url": "",
            "pr_url": "https://github.com/org/api/pull/42" if create_pr else "",
            "pr_number": 42 if create_pr else None,
            "created_pr": create_pr,
        }

    monkeypatch.setattr(github_client, "push_agents_md_to_github", fake_push)
    pushed = asyncio.run(
        repos_route.push_agents_md("org", "api", AgentsMdPushRequest(create_pr=True))
    )
    assert pushed["pr_url"] == "https://github.com/org/api/pull/42"
    assert captured["create_pr"] is True
    doc = cols["repo_settings"].find_one({"repo_name": "org/api"})
    assert doc["agents_md_github_sha"] == "abc123def456"


def test_repo_logs_combines_scanner_ai_and_k8s_fallback(monkeypatch):
    _setup_fake_db(
        monkeypatch,
        {
            "scan_results": [
                {
                    "repo_name": "org/api",
                    "timestamp": "2026-12-30T10:00:00Z",
                    "total_vulnerabilities": 1,
                    "severity_breakdown": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                    "remediation": {"action": "ai_job_spawned", "job_name": "ai-fix-api-1"},
                    "stage_logs": {
                        "clone": {"status": "SUCCESS", "logs": "cloned org/api"},
                        "trivy_scan": {"status": "SUCCESS", "logs": "found 1 CVE"},
                        "tier1_remediation": {"status": "SUCCESS", "logs": "escalated to AI"},
                    },
                }
            ],
            "ai_remediations": [
                {
                    "repo_name": "org/api",
                    "job_name": "ai-fix-api-1",
                    "timestamp": "2026-12-30T10:05:00Z",
                    "status": "PASS",
                    "model": "prov/m1",
                    "total_tokens": 12000,
                    "gates": {"trivy_rescan": {"passed": True}},
                    "stage_logs": {
                        "clone_repo": {"status": "SUCCESS", "logs": "ai clone ok"},
                        "ai_agent_loop": {"status": "PASS", "logs": "all 3 gates passed"},
                    },
                }
            ],
        },
    )
    monkeypatch.setattr(k8s_client, "is_in_cluster", lambda: True)
    monkeypatch.setattr(
        k8s_client,
        "find_latest_k8s_jobs_for_repo",
        lambda repo_name: {"manual_scanner": None, "ai_remediator": {"job_name": "ai-fix-api-1", "status": "SUCCEEDED"}},
    )
    monkeypatch.setattr(k8s_client, "get_job_status", lambda j: {"job_name": j, "status": "SUCCEEDED", "containers": {"pr-publisher": "SUCCEEDED"}})
    monkeypatch.setattr(
        k8s_client,
        "get_job_container_logs",
        lambda j, c: "opened PR #12 with token ***REDACTED***" if c == "pr-publisher" else None,
    )

    res = asyncio.run(repos_route.get_repo_stage_logs("org", "api", live=False))
    by_key = {s["key"]: s for s in res["stages"]}
    assert list(by_key.keys()) == [
        "clone",
        "trivy_scan",
        "tier1_remediation",
        "clone_repo",
        "ai_agent_loop",
        "pr_publisher",
    ]
    assert by_key["clone"]["source"] == "mongodb"
    assert by_key["ai_agent_loop"]["status"] == "PASS"
    assert by_key["pr_publisher"]["source"] == "k8s_live"
    assert "opened PR #12" in by_key["pr_publisher"]["logs"]


def test_manual_scan_and_confirmed_manual_pr_flow(monkeypatch):
    cols = _setup_fake_db(
        monkeypatch,
        {
            "repo_settings": [{"repo_name": "org/api", "default_branch": "main", "ai_settings": {}}],
            "scan_results": [
                {
                    "repo_name": "org/api",
                    "timestamp": "2026-12-30T10:00:00Z",
                    "severity_breakdown": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0},
                }
            ],
        },
    )
    triggered = []

    def fake_trigger(repo_name, force_new_pr=False, run_remediation=True, on_local_complete=None):
        triggered.append({"repo_name": repo_name, "force_new_pr": force_new_pr, "run_remediation": run_remediation})
        return {"job_name": f"job-{len(triggered)}", "execution_mode": "k8s", "namespace": "dependency-check"}

    monkeypatch.setattr(k8s_client, "trigger_manual_scan_job", fake_trigger)
    monkeypatch.setattr(
        github_client,
        "list_open_remediation_prs",
        lambda repo_name, base_branch=None: [
            {"number": 9, "title": "security: auto-remediate", "html_url": "https://github.com/org/api/pull/9", "head_ref": "dependency-check/ai-remediation-1"}
        ],
    )

    # 1. Manual scan runs with force_new_pr=False
    scan_res = asyncio.run(repos_route.trigger_manual_scan("org", "api", ManualScanRequest(run_remediation=True)))
    assert scan_res["job"]["job_name"] == "job-1"
    assert triggered[-1]["force_new_pr"] is False

    # 2. Pre-flight detects existing open remediation PR
    preflight = asyncio.run(repos_route.pr_preflight_check("org", "api"))
    assert preflight["has_existing_pr"] is True
    assert preflight["high_critical_count"] == 3

    # 3. Unconfirmed duplicate PR creation returns 409 Conflict
    unconfirmed = asyncio.run(repos_route.create_manual_pr("org", "api", ManualPrRequest(confirm_duplicate=False)))
    assert isinstance(unconfirmed, JSONResponse)
    assert unconfirmed.status_code == 409
    assert len(triggered) == 1

    # 4. Confirmed duplicate PR creation triggers Job with force_new_pr=True
    confirmed = asyncio.run(repos_route.create_manual_pr("org", "api", ManualPrRequest(confirm_duplicate=True)))
    assert confirmed["bypassed_existing_prs"] == 1
    assert triggered[-1]["force_new_pr"] is True
    assert len(cols["manual_jobs"].docs) == 2


def test_repo_name_validation_rejects_traversal(monkeypatch):
    _setup_fake_db(monkeypatch)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(repos_route.get_repo_settings("..", "secret"))
    assert exc.value.status_code == 400


def test_repo_logs_legacy_fallback_searches_recent_execution_logs(monkeypatch):
    _setup_fake_db(
        monkeypatch,
        {
            "scan_results": [
                {
                    "repo_name": "org/older-repo",
                    "timestamp": "2026-12-29T02:00:00Z",
                    "total_vulnerabilities": 1,
                    "severity_breakdown": {"HIGH": 1},
                }
            ],
            "execution_logs": [
                {
                    "start_time": "2026-12-30T05:00:00Z",
                    "logs": "2026-12-30 [INFO] [org/other-repo] Trivy scan complete",
                },
                {
                    "start_time": "2026-12-29T02:00:00Z",
                    "logs": "2026-12-29 [INFO] [org/older-repo] Running Trivy FS scan\n2026-12-29 [INFO] [org/older-repo] Done",
                },
            ],
        },
    )
    monkeypatch.setattr(k8s_client, "is_in_cluster", lambda: False)

    res = asyncio.run(repos_route.get_repo_stage_logs("org", "older-repo", live=False))
    by_key = {s["key"]: s for s in res["stages"]}
    assert by_key["trivy_scan"]["status"] == "LEGACY"
    assert by_key["trivy_scan"]["source"] == "execution_logs_fallback"
    assert "Running Trivy FS scan" in by_key["trivy_scan"]["logs"]


def test_list_repositories_reconciles_pending_k8s_manual_jobs(monkeypatch):
    cols = _setup_fake_db(
        monkeypatch,
        {
            "repo_settings": [
                {"repo_name": "org/ai-app", "default_branch": "main", "ai_settings": {}}
            ],
            "manual_jobs": [
                {
                    "job_name": "manual-pr-org-ai-app-1",
                    "repo_name": "org/ai-app",
                    "status": "PENDING",
                    "trigger_mode": "manual_pr",
                    "execution_mode": "k8s",
                    "created_at": "2026-12-31T05:57:46Z",
                }
            ],
        },
    )
    monkeypatch.setattr(k8s_client, "is_in_cluster", lambda: True)
    monkeypatch.setattr(
        k8s_client,
        "list_dependency_check_jobs",
        lambda: {
            "by_name": {
                "manual-pr-org-ai-app-1": {"job_name": "manual-pr-org-ai-app-1", "status": "SUCCEEDED"}
            },
            "latest_ai_by_repo": {
                "org/ai-app": {"job_name": "ai-fix-org-ai-app-1", "status": "RUNNING", "creation_timestamp": "2026-12-31T05:57:53Z"}
            },
            "latest_manual_by_repo": {
                "org/ai-app": {"job_name": "manual-pr-org-ai-app-1", "status": "SUCCEEDED", "creation_timestamp": "2026-12-31T05:57:46Z"}
            },
        },
    )

    res = asyncio.run(repos_route.list_repositories())
    assert res["count"] == 1
    repo_item = res["repos"][0]
    assert repo_item["latest_manual_job"]["status"] == "SUCCEEDED"
    assert repo_item["active_ai_job"]["status"] == "RUNNING"

    persisted = cols["manual_jobs"].find_one({"job_name": "manual-pr-org-ai-app-1"})
    assert persisted["status"] == "SUCCEEDED"


def test_cluster_capacity_endpoint_local_mode(monkeypatch):
    _setup_fake_db(monkeypatch, {"manual_jobs": [{"job_name": "j1", "status": "RUNNING"}]})
    monkeypatch.setattr(k8s_client, "is_in_cluster", lambda: False)
    monkeypatch.setattr(settings, "MAX_CONCURRENT_SCAN_JOBS", 4)

    res = asyncio.run(repos_route.get_cluster_capacity())
    assert res["mode"] == "local"
    assert res["active_scan_jobs"] == 1
    assert res["available_scan_slots"] == 3


def test_batch_scan_dispatches_within_available_slots_and_cancels(monkeypatch):
    _setup_fake_db(
        monkeypatch,
        {
            "repo_settings": [
                {"repo_name": "org/r1"},
                {"repo_name": "org/r2"},
                {"repo_name": "org/r3"},
            ]
        },
    )
    monkeypatch.setattr(settings, "MAX_CONCURRENT_SCAN_JOBS", 4)
    monkeypatch.setattr(k8s_client, "is_in_cluster", lambda: False)
    monkeypatch.setattr(k8s_client, "resolve_execution_mode", lambda: "k8s")
    monkeypatch.setattr(repos_route, "_ensure_batch_dispatcher_running", lambda: None)

    cap_state = {"slots": 2, "backpressure": False}
    monkeypatch.setattr(
        k8s_client,
        "get_cluster_capacity_summary",
        lambda active_scan_jobs=None: {
            "mode": "cluster",
            "available_scan_slots": 0 if cap_state["backpressure"] else cap_state["slots"],
            "backpressure_active": cap_state["backpressure"],
            "reason": "backpressure" if cap_state["backpressure"] else "ok",
        },
    )
    triggered = []
    monkeypatch.setattr(
        k8s_client,
        "trigger_manual_scan_job",
        lambda repo_name, force_new_pr=False, run_remediation=True, on_local_complete=None, batch_id=None: (
            triggered.append((repo_name, batch_id))
            or {"job_name": f"manual-scan-{repo_name.split('/')[1]}", "execution_mode": "k8s", "namespace": "ns"}
        ),
    )

    resp = asyncio.run(
        repos_route.create_scan_batch(BatchScanRequest(scan_all=True, run_remediation=True))
    )
    batch = resp["batch"]
    assert batch["counts"]["total"] == 3
    assert batch["counts"]["running"] == 2
    assert batch["counts"]["queued"] == 1
    assert [t[0] for t in triggered] == ["org/r1", "org/r2"]

    # Simulate cluster full / backpressure so org/r3 stays queued on poll
    cap_state["backpressure"] = True

    # List & get batch endpoints
    listed = asyncio.run(repos_route.list_scan_batches(limit=5))
    assert listed["count"] == 1
    fetched = asyncio.run(repos_route.get_scan_batch(batch["batch_id"]))
    assert fetched["batch_id"] == batch["batch_id"]
    assert fetched["counts"]["queued"] == 1
    assert fetched["last_dispatch_reason"] == "backpressure"

    # Cancel remaining queued item
    cancelled = asyncio.run(repos_route.cancel_scan_batch(batch["batch_id"]))
    assert cancelled["batch"]["counts"]["cancelled"] == 1
    assert cancelled["batch"]["counts"]["queued"] == 0
