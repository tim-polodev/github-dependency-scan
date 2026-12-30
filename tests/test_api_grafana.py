import asyncio
import os

os.environ.setdefault("GITHUB_TOKEN", "ghp_test_token_1234567890")
os.environ.setdefault("AWS_SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:test")

from api import database
from api.routes import grafana


class FakeCursor(list):
    def sort(self, key, direction=1):
        self.sort_items = sorted(self, key=lambda d: str(d.get(key) or ""), reverse=(direction < 0))
        return FakeCursor(self.sort_items)

    def limit(self, n):
        return FakeCursor(self[:n])


class FakeCollection:
    def __init__(self, docs):
        self.docs = list(docs)

    def _match(self, doc, query):
        for k, v in (query or {}).items():
            val = doc.get(k)
            if isinstance(v, dict):
                if "$gte" in v and str(val or "") < str(v["$gte"]):
                    return False
                if "$lte" in v and str(val or "") > str(v["$lte"]):
                    return False
                if "$in" in v and val not in v["$in"]:
                    return False
            elif val != v:
                return False
        return True

    def find(self, query=None, projection=None):
        matched = [dict(d) for d in self.docs if self._match(d, query)]
        return FakeCursor(matched)

    def find_one(self, query=None, projection=None, sort=None):
        items = list(self.find(query, projection))
        if sort:
            key, direction = sort[0]
            items.sort(key=lambda d: str(d.get(key) or ""), reverse=(direction < 0))
        return items[0] if items else None

    def aggregate(self, pipeline):
        docs = [dict(d) for d in self.docs]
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
                                src_k = expr["$first"].lstrip("$")
                                out[out_k] = doc.get(src_k)
                        grouped[gk] = out
                docs = list(grouped.values())
        return docs


def _setup_fake_db(monkeypatch):
    collections = {
        "scan_results": FakeCollection([
            {
                "repo_name": "org/api",
                "timestamp": "2026-12-28T10:00:00Z",
                "total_vulnerabilities": 5,
                "severity_breakdown": {"CRITICAL": 2, "HIGH": 3, "MEDIUM": 0, "LOW": 0},
                "findings": [
                    {"cve": "CVE-OLD", "severity": "CRITICAL", "cvssv3_score": 9.8, "dependency": "tar@1"},
                ],
                "remediation": {},
            },
            {
                "repo_name": "org/api",
                "timestamp": "2026-12-29T10:00:00Z",
                "total_vulnerabilities": 2,
                "severity_breakdown": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
                "findings": [
                    {"cve": "CVE-1", "severity": "CRITICAL", "cvssv3_score": 9.1, "dependency": "axios@0.21"},
                    {"cve": "CVE-2", "severity": "HIGH", "cvssv3_score": 7.5, "dependency": "lodash@4.17"},
                ],
                "remediation": {"action": "existing_pr", "pr_url": "https://github.com/org/api/pull/9"},
            },
            {
                "repo_name": "org/api",
                "timestamp": "2026-12-29T15:00:00Z",
                "total_vulnerabilities": 1,
                "severity_breakdown": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
                "findings": [
                    {"cve": "CVE-2", "severity": "HIGH", "cvssv3_score": 7.5, "dependency": "lodash@4.17"},
                ],
                "remediation": {"action": "existing_pr", "pr_url": "https://github.com/org/api/pull/9"},
            },
            {
                "repo_name": "org/clean",
                "timestamp": "2026-12-29T12:00:00Z",
                "total_vulnerabilities": 0,
                "severity_breakdown": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "findings": [],
            },
        ]),
        "ai_remediations": FakeCollection([
            {
                "repo_name": "org/api",
                "timestamp": "2026-12-29T12:00:00Z",
                "status": "FAIL",
                "model": "m1",
                "retries": 2,
                "input_tokens": 1000,
                "output_tokens": 500,
                "total_tokens": 1500,
                "max_tokens": 500000,
                "pr_url": "",
                "summary": "Legacy fail without gates",
            },
            {
                "repo_name": "org/api",
                "timestamp": "2026-12-29T16:00:00Z",
                "status": "PASS",
                "model": "m1",
                "retries": 3,
                "input_tokens": 4000,
                "output_tokens": 1000,
                "total_tokens": 5000,
                "max_tokens": 2000000,
                "duration_seconds": 120.5,
                "gates": {
                    "trivy_rescan": {"passed": True},
                    "build_and_test": {"passed": True},
                    "security_and_diff": {"passed": True},
                },
                "pr_url": "https://github.com/org/api/pull/10",
                "summary": "Fixed CVEs",
                "failure_reason": "",
            },
        ]),
        "execution_logs": FakeCollection([
            {
                "job_id": "job_legacy",
                "start_time": "2026-12-28T10:00:00Z",
                "end_time": "2026-12-28T10:05:30Z",
                "status": "SUCCESS",
            },
            {
                "job_id": "job_new",
                "start_time": "2026-12-29T10:00:00Z",
                "end_time": "2026-12-29T10:00:45Z",
                "duration_seconds": 45.0,
                "status": "SUCCESS",
                "repos_scanned": 2,
                "repos_vulnerable": 1,
                "total_vulnerabilities": 1,
                "ai_jobs_spawned": 1,
            },
        ]),
    }
    monkeypatch.setattr(grafana.db, "get_collection", lambda name: collections[name])


def test_redact_mongo_uri_masks_credentials():
    raw = "mongodb://admin:supersecret@db.internal:27017/dependency_check?authSource=admin"
    masked = database.redact_mongo_uri(raw)
    assert "supersecret" not in masked
    assert "admin:" not in masked
    assert "mongodb://***:***@db.internal:27017/dependency_check" in masked


def test_grafana_overview_and_dedup(monkeypatch):
    _setup_fake_db(monkeypatch)
    ov = asyncio.run(grafana.grafana_overview())
    assert ov["tracked_repos"] == 2
    assert ov["vulnerable_repos"] == 1
    assert ov["open_critical"] == 0
    assert ov["open_high"] == 1
    assert ov["ai_runs_total"] == 2
    assert ov["ai_pass_count"] == 1
    assert ov["ai_pass_rate_pct"] == 50.0
    assert ov["ai_total_tokens"] == 6500
    assert ov["last_job_status"] == "SUCCESS"


def test_grafana_trends_dedups_per_day_repo(monkeypatch):
    _setup_fake_db(monkeypatch)
    res = asyncio.run(grafana.grafana_trends(from_dt=None, to_dt=None))
    pts = res["points"]
    assert len(pts) == 2
    assert pts[0]["timestamp"] == "2026-12-28T00:00:00Z"
    assert pts[0]["total"] == 5
    # On 2026-12-29, org/api's later scan (total=1) wins over earlier scan (total=2)
    assert pts[1]["timestamp"] == "2026-12-29T00:00:00Z"
    assert pts[1]["total"] == 1
    assert pts[1]["vulnerable_repos"] == 1


def test_grafana_repos_vulns_ai_and_executions(monkeypatch):
    _setup_fake_db(monkeypatch)

    repos = asyncio.run(grafana.grafana_repos(only_vulnerable=True))["repos"]
    assert len(repos) == 1
    assert repos[0]["repo_name"] == "org/api"
    assert repos[0]["ai_status"] == "PASS"
    assert repos[0]["ai_tokens"] == 5000

    vulns_all = asyncio.run(grafana.grafana_vulnerabilities(repo="All", severity="$__all", limit=500))["vulnerabilities"]
    assert [v["cve"] for v in vulns_all] == ["CVE-2"]
    assert asyncio.run(grafana.grafana_vulnerabilities(repo="org/api", severity="CRITICAL", limit=500))["vulnerabilities"] == []

    runs = asyncio.run(grafana.grafana_ai_remediations(from_dt=None, to_dt=None, repo=None, limit=50))["runs"]
    assert len(runs) == 2
    assert runs[0]["gate_trivy"] == "PASS"
    assert runs[0]["duration_seconds"] == 120.5
    assert runs[1]["gate_trivy"] == "N/A"

    token_pts = asyncio.run(grafana.grafana_ai_token_trends(from_dt=None, to_dt=None))["points"]
    assert [p["total_tokens"] for p in token_pts] == [1500, 5000]

    execs = asyncio.run(grafana.grafana_executions(limit=30))["executions"]
    assert execs[0]["job_id"] == "job_new"
    assert execs[0]["duration_seconds"] == 45.0
    assert execs[1]["job_id"] == "job_legacy"
    assert execs[1]["duration_seconds"] == 330.0
