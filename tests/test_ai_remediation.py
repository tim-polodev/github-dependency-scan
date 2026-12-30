import json
import os
import subprocess
from unittest.mock import MagicMock

import pytest

os.environ.setdefault("GITHUB_TOKEN", "ghp_test_token_1234567890")
os.environ.setdefault("AWS_SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:test")

from scanner import ai_worker, alerting, config, k8s_jobs, remediation, report, utils


def test_parse_trivy_detailed_extracts_fixed_version_and_filters():
    raw = {
        "Results": [
            {
                "Target": "package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-1001",
                        "PkgName": "axios",
                        "InstalledVersion": "0.21.1",
                        "FixedVersion": "1.6.0",
                        "Severity": "CRITICAL",
                        "Title": "SSRF in axios",
                        "Description": "B" * 500,
                    },
                    {
                        "VulnerabilityID": "CVE-2025-1002",
                        "PkgName": "minor-lib",
                        "InstalledVersion": "1.0.0",
                        "Severity": "MEDIUM",
                    },
                ],
            }
        ]
    }
    detailed = report.parse_trivy_detailed(raw, min_severity="HIGH")
    assert len(detailed) == 1
    assert detailed[0]["cve"] == "CVE-2025-1001"
    assert detailed[0]["fixed_version"] == "1.6.0"
    assert detailed[0]["description"].endswith("...")
    assert len(detailed[0]["description"]) == 403


def test_sanitize_job_name_and_brief_round_trip():
    name = k8s_jobs.sanitize_job_name("My_Org/Super_Long_Repository_Name_Here_1234567890", timestamp="20261229120000")
    assert len(name) <= 63
    assert name.startswith("ai-fix-")
    assert name.islower()
    assert "_" not in name and "/" not in name

    brief = k8s_jobs.build_brief(
        {"full_name": "org/repo", "clone_url": "https://github.com/org/repo.git", "default_branch": "main"},
        [{"cve": "CVE-2025-1", "pkg_name": "pkg", "installed_version": "1.0", "fixed_version": "2.0", "target": "package.json", "severity": "HIGH", "title": "t", "description": "bad\x00desc"}],
        tier1_summary="1 remaining",
    )
    encoded = k8s_jobs.encode_brief(brief)
    decoded = k8s_jobs.decode_brief(encoded)
    assert decoded["repo_name"] == "org/repo"
    assert "\x00" not in decoded["findings"][0]["description"]


def test_build_remediation_job_manifest_split_privilege(monkeypatch):
    monkeypatch.setattr(config, "AI_JOB_IMAGE", "ghcr.io/example/remediator:latest")
    monkeypatch.setattr(config, "AI_MODEL", "custom-provider/model-x")
    monkeypatch.setattr(config, "AI_FALLBACK_MODEL", "backup-provider/model-y")
    monkeypatch.setattr(config, "AI_MAX_TOKENS", 250000)
    monkeypatch.setattr(config, "AI_MAX_RETRIES", 4)
    monkeypatch.setattr(config, "AI_JOB_TIMEOUT_SECONDS", 1200)
    monkeypatch.setattr(config, "AI_JOB_MEMORY_LIMIT", "3Gi")

    manifest = k8s_jobs.build_remediation_job_manifest(
        {"full_name": "org/app", "clone_url": "https://github.com/org/app.git", "default_branch": "main"},
        [{"cve": "CVE-2025-1", "pkg_name": "pkg", "installed_version": "1.0", "severity": "CRITICAL"}],
        namespace="security-ns",
        timestamp="20261229120000",
    )
    pod_spec = manifest["spec"]["template"]["spec"]
    assert manifest["metadata"]["namespace"] == "security-ns"
    assert manifest["spec"]["activeDeadlineSeconds"] == 1200
    assert pod_spec["automountServiceAccountToken"] is False
    assert pod_spec["securityContext"]["runAsNonRoot"] is True

    init_map = {c["name"]: c for c in pod_spec["initContainers"]}
    agent = init_map["ai-agent-loop"]
    agent_env_names = {e["name"] for e in agent["env"]}
    assert "GITHUB_TOKEN" not in agent_env_names
    assert "AWS_ACCESS_KEY_ID" not in agent_env_names
    assert "MONGO_URI" not in agent_env_names
    assert agent["resources"]["limits"]["memory"] == "3Gi"

    env_vals = {e["name"]: e.get("value") for e in agent["env"]}
    assert env_vals["AI_MODEL"] == "custom-provider/model-x"
    assert env_vals["AI_FALLBACK_MODEL"] == "backup-provider/model-y"
    assert env_vals["AI_MAX_TOKENS"] == "250000"
    assert env_vals["AI_JOB_TIMEOUT_SECONDS"] == "1200"
    assert env_vals["AI_MAX_RETRIES"] == "4"

    publisher = pod_spec["containers"][0]
    assert publisher["name"] == "pr-publisher"
    assert not publisher.get("envFrom")


def test_spawn_ai_remediation_job_enforces_concurrency(monkeypatch):
    monkeypatch.setattr(config, "AI_REMEDIATION_ENABLED", True)
    monkeypatch.setattr(config, "AI_MODEL", "provider/model")
    monkeypatch.setattr(config, "AI_JOB_IMAGE", "ghcr.io/example/remediator:latest")
    monkeypatch.setattr(config, "AI_MAX_CONCURRENT_JOBS", 1)

    calls = iter([0, 1])  # 0 active for repo, 1 active globally -> defer
    monkeypatch.setattr(k8s_jobs, "count_active_remediation_jobs", lambda namespace=None, repo_label=None: next(calls))
    post_mock = MagicMock()
    monkeypatch.setattr(k8s_jobs.requests, "post", post_mock)

    result = k8s_jobs.spawn_ai_remediation_job({"full_name": "org/app"}, [])
    assert result is None
    post_mock.assert_not_called()


def test_check_diff_policy_blocks_workflows_env_and_skipped_tests(monkeypatch, tmp_path):
    def fake_run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None):
        if cmd[:2] == ["git", "status"]:
            return subprocess.CompletedProcess(
                cmd, 0,
                stdout=" M package.json\n M .github/workflows/ci.yml\n D tests/test_auth.py\n?? .env.local\n",
                stderr="",
            )
        return subprocess.CompletedProcess(
            cmd, 0,
            stdout="+it.skip('broken test', () => {})\n+@pytest.mark.skip\n",
            stderr="",
        )

    monkeypatch.setattr(ai_worker, "run_cmd", fake_run_cmd)
    ok, violations, changed = ai_worker.check_diff_policy(str(tmp_path))
    assert ok is False
    assert len(changed) == 4
    joined = "\n".join(violations)
    assert ".github/workflows/ci.yml" in joined
    assert "tests/test_auth.py" in joined
    assert ".env.local" in joined
    assert "Test skip annotation" in joined


def test_check_diff_policy_allows_deps_source_and_env_example(monkeypatch, tmp_path):
    def fake_run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None):
        if cmd[:2] == ["git", "status"]:
            return subprocess.CompletedProcess(
                cmd, 0,
                stdout=" M package.json\n M src/http.js\n M .env.example\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="+const client = axios.create();\n", stderr="")

    monkeypatch.setattr(ai_worker, "run_cmd", fake_run_cmd)
    ok, violations, changed = ai_worker.check_diff_policy(str(tmp_path))
    assert ok is True
    assert violations == []
    assert len(changed) == 3


def test_parse_opencode_json_output_counts_tokens():
    jsonl = "\n".join([
        json.dumps({"type": "text", "part": {"text": "Updated axios to 1.6.0"}}),
        json.dumps({"type": "step_finish", "part": {"tokens": {"input": 1000, "output": 400, "reasoning": 100}, "cost": 0.0}}),
    ])
    parsed = ai_worker.parse_opencode_json_output(jsonl)
    assert parsed["input_tokens"] == 1000
    assert parsed["output_tokens"] == 500
    assert parsed["total_tokens"] == 1500
    assert "Updated axios" in parsed["summary"]

    jsonl_usage = json.dumps({"usage": {"prompt_tokens": 300, "completion_tokens": 200}})
    parsed2 = ai_worker.parse_opencode_json_output(jsonl_usage)
    assert parsed2["input_tokens"] == 300
    assert parsed2["output_tokens"] == 200
    assert parsed2["total_tokens"] == 500


def test_cmd_remediate_switches_to_fallback_and_tracks_tokens(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    repo_dir = ws / "repo"
    repo_dir.mkdir(parents=True)
    brief = {
        "repo_name": "org/app",
        "clone_url": "https://github.com/org/app.git",
        "default_branch": "main",
        "findings": [{"cve": "CVE-2025-1", "pkg_name": "pkg", "target": "package.json", "severity": "HIGH"}],
    }
    (ws / "brief.json").write_text(json.dumps(brief))

    monkeypatch.setenv("WORKSPACE_DIR", str(ws))
    monkeypatch.setattr(config, "AI_MODEL", "primary/m1")
    monkeypatch.setattr(config, "AI_FALLBACK_MODEL", "fallback/m2")
    monkeypatch.setattr(config, "AI_MAX_RETRIES", 3)
    monkeypatch.setattr(config, "AI_MAX_TOKENS", 1000)
    monkeypatch.setattr(ai_worker, "_run_tier1_and_refresh_baseline", lambda r, n: None)

    seen_models = []

    def fake_opencode(model, prompt, rdir, **kwargs):
        seen_models.append(model)
        if model == "primary/m1":
            return 1, {"input_tokens": 100, "output_tokens": 0, "total_tokens": 100, "errors": ["rate limit"], "summary": ""}, "429"
        return 0, {"input_tokens": 200, "output_tokens": 100, "total_tokens": 300, "errors": [], "summary": "Fixed"}, ""

    monkeypatch.setattr(ai_worker, "_run_opencode_attempt", fake_opencode)
    monkeypatch.setattr(ai_worker, "run_trivy_gate", lambda r, t: (True, "ok"))
    monkeypatch.setattr(ai_worker, "run_build_test_gate", lambda r: (True, "ok"))
    monkeypatch.setattr(ai_worker, "run_security_diff_gate", lambda r: (True, "ok"))

    ai_worker.cmd_remediate()
    res = json.loads((ws / "result.json").read_text())
    assert seen_models == ["primary/m1", "fallback/m2"]
    assert res["status"] == "PASS"
    assert res["fallback_used"] is True
    assert res["model"] == "fallback/m2"
    assert res["retries"] == 2
    assert res["total_tokens"] == 400
    assert res["max_tokens"] == 1000


def test_cmd_remediate_enforces_token_cap(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    (ws / "repo").mkdir(parents=True)
    brief = {
        "repo_name": "org/app",
        "clone_url": "https://github.com/org/app.git",
        "default_branch": "main",
        "findings": [{"cve": "CVE-2025-1", "pkg_name": "pkg", "target": "package.json", "severity": "HIGH"}],
    }
    (ws / "brief.json").write_text(json.dumps(brief))
    monkeypatch.setenv("WORKSPACE_DIR", str(ws))
    monkeypatch.setattr(config, "AI_MODEL", "primary/m1")
    monkeypatch.setattr(config, "AI_FALLBACK_MODEL", "")
    monkeypatch.setattr(config, "AI_MAX_RETRIES", 3)
    monkeypatch.setattr(config, "AI_MAX_TOKENS", 500)
    monkeypatch.setattr(ai_worker, "_run_tier1_and_refresh_baseline", lambda r, n: None)

    calls = 0

    def fake_opencode(model, prompt, rdir, **kwargs):
        nonlocal calls
        calls += 1
        return 0, {"input_tokens": 400, "output_tokens": 200, "total_tokens": 600, "errors": [], "summary": ""}, ""

    monkeypatch.setattr(ai_worker, "_run_opencode_attempt", fake_opencode)
    monkeypatch.setattr(ai_worker, "run_trivy_gate", lambda r, t: (False, "still vulnerable"))

    ai_worker.cmd_remediate()
    res = json.loads((ws / "result.json").read_text())
    assert calls == 1
    assert res["status"] == "FAIL"
    assert res["total_tokens"] == 600
    assert "Token cap reached" in res["failure_reason"]


def test_cmd_remediate_uses_tier1_baseline_and_respects_deadline(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    (ws / "repo").mkdir(parents=True)
    brief = {
        "repo_name": "org/app",
        "clone_url": "https://github.com/org/app.git",
        "default_branch": "main",
        "findings": [{"cve": "CVE-2025-OLD", "pkg_name": "old", "target": "package-lock.json", "severity": "HIGH"}],
    }
    (ws / "brief.json").write_text(json.dumps(brief))
    monkeypatch.setenv("WORKSPACE_DIR", str(ws))
    monkeypatch.setattr(config, "AI_MODEL", "primary/m1")
    monkeypatch.setattr(config, "AI_MAX_RETRIES", 3)
    monkeypatch.setattr(config, "AI_MAX_TOKENS", 50000)
    monkeypatch.setattr(config, "AI_JOB_TIMEOUT_SECONDS", 120)

    live_findings = [{"cve": "CVE-2025-LIVE", "pkg_name": "live", "target": "package-lock.json", "severity": "CRITICAL"}]
    monkeypatch.setattr(ai_worker, "_run_tier1_and_refresh_baseline", lambda r, n: live_findings)

    seen_targets = []
    monkeypatch.setattr(ai_worker, "run_trivy_gate", lambda r, t: (seen_targets.append(t) or True, "ok"))
    monkeypatch.setattr(ai_worker, "run_build_test_gate", lambda r: (True, "ok"))
    monkeypatch.setattr(ai_worker, "run_security_diff_gate", lambda r: (True, "ok"))
    monkeypatch.setattr(
        ai_worker,
        "_run_opencode_attempt",
        lambda m, p, r, **kw: (0, {"input_tokens": 100, "output_tokens": 50, "total_tokens": 150, "errors": [], "summary": "ok"}, ""),
    )

    ai_worker.cmd_remediate()
    assert seen_targets == [{("CVE-2025-LIVE", "live", "package-lock.json")}]

    # Verify deadline stops loop cleanly without running opencode
    monkeypatch.setattr(ai_worker.time, "monotonic", MagicMock(side_effect=[0.0, 200.0]))
    opencode_mock = MagicMock()
    monkeypatch.setattr(ai_worker, "_run_opencode_attempt", opencode_mock)
    ai_worker.cmd_remediate()
    opencode_mock.assert_not_called()
    res = json.loads((ws / "result.json").read_text())
    assert "Wall-clock time budget exhausted" in res["failure_reason"]


def test_tier1_hands_off_to_ai_job_when_cves_remain(monkeypatch, tmp_path):
    (tmp_path / "package.json").write_text('{"name":"demo"}\n')
    monkeypatch.setattr(config, "AI_REMEDIATION_ENABLED", True)
    monkeypatch.setattr(remediation, "find_open_auto_remediation_pr", lambda r, b: None)
    monkeypatch.setattr(remediation, "run_cmd", lambda cmd, cwd=None, check=True, capture=True, timeout=None: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""))
    monkeypatch.setattr(
        remediation,
        "_rescan_remaining_detailed",
        lambda d: [{"cve": "CVE-2025-9", "pkg_name": "foo", "installed_version": "1.0", "target": "package-lock.json", "severity": "HIGH"}],
    )
    spawn_mock = MagicMock(return_value="ai-fix-demo")
    monkeypatch.setattr(remediation, "spawn_ai_remediation_job", spawn_mock)

    remediation.remediate_and_create_pr(
        {"full_name": "org/demo", "default_branch": "main"},
        str(tmp_path),
        {"findings": []},
    )
    spawn_mock.assert_called_once()


def test_redact_secrets_masks_api_keys_and_bearer(monkeypatch):
    monkeypatch.setenv("CUSTOM_AI_API_KEY", "sk-custom-super-secret-value")
    sample = "Authorization: Bearer abcdefgh12345678 and key=sk-custom-super-secret-value"
    masked = utils.redact_secrets(sample)
    assert "abcdefgh12345678" not in masked
    assert "sk-custom-super-secret-value" not in masked
    assert "Bearer ***" in masked


def test_send_alert_includes_pr_and_ai_job_links(monkeypatch):
    published = {}

    class FakeSNS:
        def publish(self, TopicArn, Subject, Message):
            published["subject"] = Subject
            published["message"] = Message
            return {"MessageId": "msg-123"}

    monkeypatch.setattr(alerting.boto3, "client", lambda service, region_name=None: FakeSNS())

    results = [
        {
            "repo_name": "org/repo-pr",
            "findings": [{"cve": "CVE-1"}],
            "severity_breakdown": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "remediation": {"action": "pr_created", "pr_url": "https://github.com/org/repo-pr/pull/10"},
        },
        {
            "repo_name": "org/repo-existing",
            "findings": [{"cve": "CVE-2"}],
            "severity_breakdown": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
            "remediation": {"action": "existing_pr", "pr_url": "https://github.com/org/repo-existing/pull/5"},
        },
        {
            "repo_name": "org/repo-ai",
            "findings": [{"cve": "CVE-3"}],
            "severity_breakdown": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0},
            "remediation": {"action": "ai_job_spawned", "job_name": "ai-fix-repo-ai-123"},
        },
    ]

    alerting.send_alert(results)
    msg = published["message"]
    assert "OWASP" not in msg
    assert "Pull Request: https://github.com/org/repo-pr/pull/10" in msg
    assert "Pull Request (existing): https://github.com/org/repo-existing/pull/5" in msg
    assert "AI Remediation Job: ai-fix-repo-ai-123 (in progress)" in msg


def test_cmd_publish_skips_self_review_and_requests_other_reviewer(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    repo_dir = ws / "repo"
    repo_dir.mkdir(parents=True)
    monkeypatch.setenv("WORKSPACE_DIR", str(ws))
    monkeypatch.setattr(ai_worker, "check_diff_policy", lambda d: (True, [], ["package.json"]))
    monkeypatch.setattr(ai_worker, "run_cmd", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""))
    monkeypatch.setattr(ai_worker, "save_ai_remediation_record", lambda rec: None)
    monkeypatch.setattr(ai_worker, "close_mongo_client", lambda: None)
    monkeypatch.setattr(ai_worker, "_send_sns_notification", lambda s, m: None)

    for owner_login, pr_author, expect_review_call in [
        ("Alice", "alice", False),
        ("Bob", "alice", True),
    ]:
        brief = {
            "repo_name": "org/app",
            "clone_url": "https://github.com/org/app.git",
            "default_branch": "main",
            "owner_login": owner_login,
            "findings": [],
        }
        result = {"status": "PASS", "model": "m", "summary": "ok"}
        (ws / "brief.json").write_text(json.dumps(brief))
        (ws / "result.json").write_text(json.dumps(result))

        calls = []

        def fake_post(url, headers=None, json=None, timeout=None):
            calls.append((url, json))
            resp = MagicMock()
            if url.endswith("/pulls"):
                resp.status_code = 201
                resp.json.return_value = {
                    "number": 7,
                    "html_url": "https://github.com/org/app/pull/7",
                    "user": {"login": pr_author},
                }
            else:
                resp.status_code = 201
                resp.text = ""
            return resp

        monkeypatch.setattr(ai_worker, "github_post_with_connect_retry", fake_post)
        ai_worker.cmd_publish()

        review_calls = [c for c in calls if c[0].endswith("/requested_reviewers")]
        if expect_review_call:
            assert len(review_calls) == 1
            assert review_calls[0][1] == {"reviewers": [owner_login]}
        else:
            assert review_calls == []


def test_log_opencode_event_streams_and_redacts(monkeypatch, caplog):
    monkeypatch.setenv("CUSTOM_PROVIDER_API_KEY", "sk-secret-provider-key-999")
    caplog.set_level("INFO")

    events = [
        "not json output",
        json.dumps({"type": "tool_use", "part": {"tool": "bash", "state": {"input": {"command": "echo sk-secret-provider-key-999"}}}}),
        json.dumps({"type": "step_finish", "part": {"tokens": {"input": 120, "output": 45}, "cost": 0.0123}}),
        json.dumps({"type": "text", "part": {"text": "Updated axios with key sk-secret-provider-key-999"}}),
        json.dumps({"type": "error", "error": "rate limit for sk-secret-provider-key-999"}),
    ]
    for line in events:
        ai_worker._log_opencode_event(line)

    joined = "\n".join(rec.message for rec in caplog.records)
    assert "sk-secret-provider-key-999" not in joined
    assert "[opencode] tool=bash:" in joined
    assert "[opencode] step_finish: in=120 out=45 (step_total=165)" in joined
    assert "[opencode] Updated axios with key ***" in joined
    assert "[opencode] error: rate limit for ***" in joined


def test_cmd_publish_on_failure_skips_github_and_sends_sns_email(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    (ws / "repo").mkdir(parents=True)
    brief = {
        "repo_name": "org/app",
        "clone_url": "https://github.com/org/app.git",
        "default_branch": "main",
        "findings": [
            {
                "cve": "CVE-2025-1234",
                "severity": "CRITICAL",
                "pkg_name": "tar",
                "installed_version": "6.2.1",
                "fixed_version": "7.5.0",
                "target": "package-lock.json",
            }
        ],
    }
    result = {
        "status": "FAIL",
        "model": "primary/model-a",
        "fallback_used": True,
        "retries": 2,
        "input_tokens": 12000,
        "output_tokens": 3000,
        "total_tokens": 15000,
        "max_tokens": 500000,
        "gates": {
            "trivy_rescan": {"passed": True, "detail": "0 remaining"},
            "build_and_test": {"passed": False, "detail": "npm test failed"},
        },
        "failure_reason": "Gate 2 failed: missing provider",
        "summary": "Upgraded tar to 7.5.0 but tests failed.",
    }
    (ws / "brief.json").write_text(json.dumps(brief))
    (ws / "result.json").write_text(json.dumps(result))

    monkeypatch.setenv("WORKSPACE_DIR", str(ws))
    post_mock = MagicMock()
    run_cmd_mock = MagicMock()
    audit_records = []
    sent = {}

    monkeypatch.setattr(ai_worker, "github_post_with_connect_retry", post_mock)
    monkeypatch.setattr(ai_worker, "run_cmd", run_cmd_mock)
    monkeypatch.setattr(ai_worker, "save_ai_remediation_record", lambda rec: audit_records.append(rec))
    monkeypatch.setattr(ai_worker, "close_mongo_client", lambda: None)
    monkeypatch.setattr(ai_worker, "_send_sns_notification", lambda s, m: sent.update({"subject": s, "message": m}))

    ai_worker.cmd_publish()

    post_mock.assert_not_called()
    run_cmd_mock.assert_not_called()
    assert len(audit_records) == 1
    assert audit_records[0]["status"] == "FAIL"
    assert audit_records[0]["pr_url"] == ""
    assert "AI Remediation Failed: org/app" in sent["subject"]
    msg = sent["message"]
    assert "No Pull Request or GitHub Issue was created." in msg
    assert "primary/model-a" in msg
    assert "15,000 / 500,000 (12,000 in, 3,000 out)" in msg
    assert "trivy_rescan: PASS - 0 remaining" in msg
    assert "build_and_test: FAIL - npm test failed" in msg
    assert "CVE-2025-1234 (CRITICAL)" in msg
    assert "Gate 2 failed: missing provider" in msg
    assert "Upgraded tar to 7.5.0" in msg


def test_git_push_with_retry_recovers_from_timeout(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_worker.time, "sleep", lambda s: None)
    attempts = {"n": 0}

    def fake_run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None, env=None):
        attempts["n"] += 1
        assert env is not None and env.get("GIT_TERMINAL_PROMPT") == "0"
        if attempts["n"] == 1:
            return subprocess.CompletedProcess(cmd, 124, "", "Command timed out")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(ai_worker, "run_cmd", fake_run_cmd)
    ai_worker._git_push_with_retry(str(tmp_path), "https://github.com/org/app.git", "HEAD:refs/heads/b", "org/app")
    assert attempts["n"] == 2


def test_cmd_publish_catches_push_error_and_sends_failure_email(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    (ws / "repo").mkdir(parents=True)
    brief = {
        "repo_name": "org/app",
        "clone_url": "https://github.com/org/app.git",
        "default_branch": "main",
        "findings": [],
    }
    result = {
        "status": "PASS",
        "model": "primary/model-a",
        "retries": 1,
        "input_tokens": 500,
        "output_tokens": 200,
        "total_tokens": 700,
        "max_tokens": 500000,
        "summary": "Fixed",
    }
    (ws / "brief.json").write_text(json.dumps(brief))
    (ws / "result.json").write_text(json.dumps(result))

    monkeypatch.setenv("WORKSPACE_DIR", str(ws))
    monkeypatch.setattr(ai_worker, "check_diff_policy", lambda d: (True, [], ["package.json"]))
    monkeypatch.setattr(ai_worker, "run_cmd", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""))
    monkeypatch.setattr(
        ai_worker,
        "_git_push_with_retry",
        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("git push failed after 3 attempts: Command timed out")),
    )
    audit_records = []
    sent = {}
    monkeypatch.setattr(ai_worker, "save_ai_remediation_record", lambda rec: audit_records.append(rec))
    monkeypatch.setattr(ai_worker, "close_mongo_client", lambda: None)
    monkeypatch.setattr(ai_worker, "_send_sns_notification", lambda s, m: sent.update({"subject": s, "message": m}))

    ai_worker.cmd_publish()
    assert len(audit_records) == 1
    assert audit_records[0]["status"] == "FAIL"
    assert "AI Remediation Failed: org/app" in sent["subject"]
    assert "git push failed after 3 attempts" in sent["message"]
