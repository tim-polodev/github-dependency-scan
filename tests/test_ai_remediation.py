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
    assert res["attempts"] == 2
    assert res["retries"] == 1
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
    monkeypatch.setattr(ai_worker.time, "monotonic", MagicMock(side_effect=[0.0, 200.0, 201.0]))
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
    monkeypatch.setattr(remediation, "run_cmd", lambda cmd, cwd=None, check=True, capture=True, timeout=None, env=None: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""))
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


def test_parse_trivy_detailed_ignore_unfixed():
    raw = {
        "Results": [
            {
                "Target": "package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-FIX",
                        "PkgName": "axios",
                        "InstalledVersion": "0.21.1",
                        "FixedVersion": "1.6.0",
                        "Severity": "HIGH",
                    },
                    {
                        "VulnerabilityID": "CVE-2025-NOFIX",
                        "PkgName": "legacy-lib",
                        "InstalledVersion": "1.0.0",
                        "FixedVersion": "   ",
                        "Severity": "CRITICAL",
                    },
                ],
            }
        ]
    }
    all_items = report.parse_trivy_detailed(raw, min_severity="HIGH", ignore_unfixed=False)
    fixable_items = report.parse_trivy_detailed(raw, min_severity="HIGH", ignore_unfixed=True)
    assert [i["cve"] for i in all_items] == ["CVE-2025-FIX", "CVE-2025-NOFIX"]
    assert [i["cve"] for i in fixable_items] == ["CVE-2025-FIX"]


def test_build_remediation_job_manifest_memory_and_audit_fields(monkeypatch):
    monkeypatch.setattr(config, "AI_JOB_IMAGE", "ghcr.io/example/remediator:latest")
    monkeypatch.setattr(config, "AI_JOB_MEMORY_LIMIT", "4Gi")
    monkeypatch.setattr(config, "AI_JOB_NODE_MAX_OLD_SPACE_MB", 2560)
    monkeypatch.setattr(config, "AI_IGNORE_UNFIXED", True)

    manifest = k8s_jobs.build_remediation_job_manifest(
        {"full_name": "org/app", "clone_url": "https://github.com/org/app.git", "default_branch": "main"},
        [],
        namespace="security-ns",
        timestamp="20261230120000",
    )
    assert manifest["metadata"]["annotations"]["dependency-check/repo-name"] == "org/app"
    assert manifest["spec"]["ttlSecondsAfterFinished"] == 93600

    pod_spec = manifest["spec"]["template"]["spec"]
    volumes = {v["name"]: v for v in pod_spec["volumes"]}
    assert volumes["workspace"]["emptyDir"]["sizeLimit"] == "4Gi"

    init_map = {c["name"]: c for c in pod_spec["initContainers"]}
    agent_env = {e["name"]: e.get("value") for e in init_map["ai-agent-loop"]["env"]}
    assert agent_env["NODE_OPTIONS"] == "--max-old-space-size=2560"
    assert agent_env["AI_JOB_NODE_MAX_OLD_SPACE_MB"] == "2560"
    assert agent_env["AI_IGNORE_UNFIXED"] == "true"

    pub_env = {e["name"]: e.get("value") for e in pod_spec["containers"][0]["env"]}
    assert pub_env["JOB_NAME"] == manifest["metadata"]["name"]


def test_build_remediation_prompt_includes_memory_guardrail(monkeypatch):
    monkeypatch.setattr(config, "AI_JOB_NODE_MAX_OLD_SPACE_MB", 2560)
    monkeypatch.delenv("AI_JOB_NODE_MAX_OLD_SPACE_MB", raising=False)
    prompt = ai_worker.build_remediation_prompt({"repo_name": "org/app", "findings": []})
    assert "--max-old-space-size=2560" in prompt
    assert "Do NOT raise --max-old-space-size above 2560" in prompt


def test_tier1_uses_package_lock_only_and_skips_unfixed_ai_spawn(monkeypatch, tmp_path):
    (tmp_path / "package.json").write_text('{"name":"demo"}\n')
    (tmp_path / "package-lock.json").write_text('{"name":"demo","lockfileVersion":3}\n')
    monkeypatch.setattr(config, "AI_REMEDIATION_ENABLED", True)
    monkeypatch.setattr(config, "AI_IGNORE_UNFIXED", True)
    monkeypatch.setattr(remediation, "find_open_auto_remediation_pr", lambda r, b: None)

    recorded_cmds = []

    def fake_run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None, env=None):
        recorded_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(remediation, "run_cmd", fake_run_cmd)
    monkeypatch.setattr(remediation, "_rescan_remaining_detailed", lambda d: None)
    spawn_mock = MagicMock(return_value="ai-fix-demo")
    monkeypatch.setattr(remediation, "spawn_ai_remediation_job", spawn_mock)

    raw_only_unfixed = {
        "Results": [
            {
                "Target": "package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-NOFIX",
                        "PkgName": "legacy",
                        "InstalledVersion": "1.0.0",
                        "FixedVersion": "",
                        "Severity": "HIGH",
                    }
                ],
            }
        ]
    }
    remediation.remediate_and_create_pr(
        {"full_name": "org/demo", "default_branch": "main"},
        str(tmp_path),
        {"findings": []},
        raw_report_data=raw_only_unfixed,
    )
    assert ["npm", "audit", "fix", "--ignore-scripts", "--package-lock-only"] in recorded_cmds
    spawn_mock.assert_not_called()


def test_run_trivy_gate_ignores_unfixed_when_enabled(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "AI_IGNORE_UNFIXED", True)
    monkeypatch.setattr(ai_worker, "_get_writable_trivy_cache", lambda: str(tmp_path))

    raw_report = {
        "Results": [
            {
                "Target": "package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-UNFIXED",
                        "PkgName": "unfixable",
                        "InstalledVersion": "1.0.0",
                        "FixedVersion": "",
                        "Severity": "HIGH",
                    }
                ],
            }
        ]
    }

    def fake_run_cmd(cmd, capture=True, timeout=None):
        out_idx = cmd.index("--output") + 1
        with open(cmd[out_idx], "w") as f:
            json.dump(raw_report, f)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(ai_worker, "run_cmd", fake_run_cmd)
    ok, msg = ai_worker.run_trivy_gate(str(tmp_path), set())
    assert ok is True
    assert "0 target and 0 new" in msg


def test_reconcile_oomkilled_remediation_jobs(monkeypatch):
    monkeypatch.setattr(config, "AI_REMEDIATION_ENABLED", True)
    monkeypatch.setattr(config, "AI_MODEL", "primary/model-x")
    monkeypatch.setattr(config, "AI_MAX_TOKENS", 500000)
    monkeypatch.setattr(config, "AI_JOB_MEMORY_LIMIT", "4Gi")
    monkeypatch.setattr(config, "AWS_SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:test")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test-key")
    monkeypatch.setattr(k8s_jobs, "_in_cluster_auth", lambda: ({"Authorization": "Bearer tok"}, True))

    jobs_payload = {
        "items": [
            {
                "metadata": {
                    "name": "ai-fix-oom",
                    "labels": {"dependency-check/repo": "org-app-12345678"},
                    "annotations": {"dependency-check/repo-name": "org/app"},
                },
                "status": {"failed": 1, "startTime": "2026-12-30T04:00:00Z"},
                "spec": {
                    "template": {
                        "spec": {
                            "initContainers": [
                                {"name": "ai-agent-loop", "resources": {"limits": {"memory": "2Gi"}}}
                            ],
                            "containers": [{"name": "pr-publisher"}],
                        }
                    }
                },
            },
            {
                "metadata": {
                    "name": "ai-fix-already-reported",
                    "annotations": {"dependency-check/oom-reported": "true"},
                },
                "status": {"failed": 1},
            },
            {
                "metadata": {"name": "ai-fix-published"},
                "status": {"failed": 1},
            },
        ]
    }

    pods_by_job = {
        "job-name=ai-fix-oom": {
            "items": [
                {
                    "metadata": {"name": "ai-fix-oom-pod"},
                    "status": {
                        "initContainerStatuses": [
                            {
                                "name": "ai-agent-loop",
                                "state": {
                                    "terminated": {
                                        "reason": "OOMKilled",
                                        "exitCode": 137,
                                        "finishedAt": "2026-12-30T04:10:00Z",
                                    }
                                },
                            }
                        ],
                        "containerStatuses": [],
                    },
                }
            ]
        },
        "job-name=ai-fix-published": {
            "items": [
                {
                    "metadata": {"name": "ai-fix-published-pod"},
                    "status": {
                        "initContainerStatuses": [
                            {
                                "name": "ai-agent-loop",
                                "state": {"terminated": {"reason": "OOMKilled", "exitCode": 137}},
                            }
                        ],
                        "containerStatuses": [
                            {
                                "name": "pr-publisher",
                                "state": {"terminated": {"reason": "Completed", "exitCode": 0}},
                            }
                        ],
                    },
                }
            ]
        },
    }

    def fake_get(url, headers=None, params=None, verify=None, timeout=None):
        resp = MagicMock()
        resp.status_code = 200
        if url.endswith("/jobs"):
            resp.json.return_value = jobs_payload
        else:
            resp.json.return_value = pods_by_job.get(params["labelSelector"], {"items": []})
        return resp

    patched = []

    def fake_patch(url, headers=None, json=None, verify=None, timeout=None):
        patched.append((url, json))
        resp = MagicMock()
        resp.status_code = 200
        return resp

    saved_records = []
    sns_calls = []

    class FakeSNS:
        def publish(self, TopicArn, Subject, Message):
            sns_calls.append((Subject, Message))

    monkeypatch.setattr(k8s_jobs.requests, "get", fake_get)
    monkeypatch.setattr(k8s_jobs.requests, "patch", fake_patch)
    monkeypatch.setattr(k8s_jobs, "has_ai_remediation_record", lambda name: False)
    monkeypatch.setattr(k8s_jobs, "save_ai_remediation_record", lambda rec: saved_records.append(rec))
    monkeypatch.setattr(k8s_jobs.boto3, "client", lambda service, region_name=None: FakeSNS())

    reported = k8s_jobs.reconcile_oomkilled_remediation_jobs(namespace="dependency-check")
    assert len(reported) == 1
    assert len(saved_records) == 1
    rec = saved_records[0]
    assert rec["repo_name"] == "org/app"
    assert rec["job_name"] == "ai-fix-oom"
    assert rec["status"] == "FAIL"
    assert rec["duration_seconds"] == 600.0
    assert "OOMKilled" in rec["failure_reason"]
    assert "memory limit=2Gi" in rec["failure_reason"]
    assert len(sns_calls) == 1
    assert "OOMKilled: org/app" in sns_calls[0][0]
    assert len(patched) == 1
    assert patched[0][0].endswith("/jobs/ai-fix-oom")
    assert patched[0][1]["metadata"]["annotations"]["dependency-check/oom-reported"] == "true"


def test_per_repo_ai_settings_override_manifest_and_clamp_memory(monkeypatch):
    monkeypatch.setattr(config, "AI_JOB_IMAGE", "ghcr.io/example/remediator:latest")
    monkeypatch.setattr(config, "AI_MODEL", "default/model")
    monkeypatch.setattr(config, "AI_JOB_MEMORY_REQUEST", "512Mi")
    monkeypatch.setattr(config, "AI_JOB_MEMORY_LIMIT", "2Gi")

    manifest = k8s_jobs.build_remediation_job_manifest(
        {"full_name": "org/small", "clone_url": "https://github.com/org/small.git", "default_branch": "main"},
        [{"cve": "CVE-2026-1", "pkg_name": "pkg", "installed_version": "1.0", "severity": "HIGH"}],
        namespace="dependency-check",
        timestamp="20261231120000",
        repo_settings={
            "ai_model": "override/model-z",
            "ai_max_tokens": 123456,
            "ai_job_timeout_seconds": 600,
            "ai_job_memory_limit": "256Mi",
            "agents_md": "# Repo rules\n- Run npm test",
        },
    )
    assert manifest["spec"]["activeDeadlineSeconds"] == 600
    init_map = {c["name"]: c for c in manifest["spec"]["template"]["spec"]["initContainers"]}
    agent = init_map["ai-agent-loop"]
    assert agent["resources"]["limits"]["memory"] == "256Mi"
    assert agent["resources"]["requests"]["memory"] == "256Mi"
    env_vals = {e["name"]: e.get("value") for e in agent["env"]}
    assert env_vals["AI_MODEL"] == "override/model-z"
    assert env_vals["AI_MAX_TOKENS"] == "123456"

    clone_env = {e["name"]: e.get("value") for e in init_map["clone-repo"]["env"]}
    decoded = k8s_jobs.decode_brief(clone_env["REMEDIATION_BRIEF_B64"])
    assert decoded["agents_md"] == "# Repo rules\n- Run npm test"


def test_inject_centralized_agents_md_restores_cleanly(tmp_path):
    agents_file = tmp_path / "AGENTS.md"

    # Case 1: no original AGENTS.md -> created during context, deleted afterward
    with ai_worker._inject_centralized_agents_md(str(tmp_path), "# Centralized"):
        assert agents_file.exists()
        assert "# Centralized" in agents_file.read_text()
    assert not agents_file.exists()

    # Case 2: original AGENTS.md exists -> appended during context, restored byte-for-byte
    original = "# Existing Repo Guide\nKeep this.\n"
    agents_file.write_text(original)
    with ai_worker._inject_centralized_agents_md(str(tmp_path), "# Centralized Extra"):
        content = agents_file.read_text()
        assert "# Existing Repo Guide" in content
        assert "# Centralized Extra" in content
    assert agents_file.read_text() == original


def test_ai_worker_persists_stage_logs_to_audit_record(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    repo_dir = ws / "repo"
    repo_dir.mkdir(parents=True)
    brief = {
        "repo_name": "org/demo",
        "clone_url": "https://github.com/org/demo.git",
        "default_branch": "main",
        "owner_login": "org",
        "findings": [],
    }
    (ws / "brief.json").write_text(json.dumps(brief))
    (ws / "result.json").write_text(json.dumps({
        "repo_name": "org/demo",
        "status": "FAIL",
        "model": "prov/m1",
        "failure_reason": "gate failed",
        "gates": {"trivy_rescan": {"passed": False, "detail": "1 left"}},
    }))

    stage_dir = ws / "stage_logs"
    stage_dir.mkdir(parents=True)
    (stage_dir / "clone_repo.json").write_text(json.dumps({"status": "SUCCESS", "logs": "cloned ok"}))
    (stage_dir / "ai_agent_loop.json").write_text(json.dumps({"status": "FAIL", "logs": "agent tried fix"}))

    saved = []
    monkeypatch.setenv("WORKSPACE_DIR", str(ws))
    monkeypatch.setattr(ai_worker, "save_ai_remediation_record", lambda rec: saved.append(rec))
    monkeypatch.setattr(ai_worker, "close_mongo_client", lambda: None)
    monkeypatch.setattr(ai_worker, "_send_sns_notification", lambda s, m: None)

    ai_worker.cmd_publish()
    assert len(saved) == 1
    stage_logs = saved[0]["stage_logs"]
    assert stage_logs["clone_repo"]["status"] == "SUCCESS"
    assert stage_logs["ai_agent_loop"]["status"] == "FAIL"
    assert "pr_publisher" in stage_logs
    assert stage_logs["pr_publisher"]["status"] == "FAIL"


def test_remediate_force_new_pr_bypasses_duplicate_check(monkeypatch, tmp_path):
    called = {"find_pr": 0}

    def fake_find_pr(repo_name, base_branch):
        called["find_pr"] += 1
        return {"number": 7, "html_url": "https://github.com/org/demo/pull/7"}

    monkeypatch.setattr(remediation, "find_open_auto_remediation_pr", fake_find_pr)
    monkeypatch.setattr(
        remediation,
        "run_cmd",
        lambda cmd, cwd=None, check=True, capture=True, timeout=None, env=None: subprocess.CompletedProcess(
            cmd, 0, stdout="", stderr=""
        ),
    )
    monkeypatch.setattr(config, "AI_REMEDIATION_ENABLED", False)

    res = remediation.remediate_and_create_pr(
        {"full_name": "org/demo", "default_branch": "main"},
        str(tmp_path),
        {"findings": []},
        force_new_pr=True,
    )
    assert called["find_pr"] == 0
    assert res is None


# ── Cluster Capacity, Parallel Fan-out & Security Hardening Tests ─────────────

def test_parse_k8s_cpu_and_memory_quantities():
    assert k8s_jobs._parse_k8s_cpu_millicores("250m") == 250
    assert k8s_jobs._parse_k8s_cpu_millicores("2") == 2000
    assert k8s_jobs._parse_k8s_cpu_millicores("1.5") == 1500
    assert k8s_jobs._parse_k8s_cpu_millicores("500000000n") == 500
    assert k8s_jobs._parse_k8s_cpu_millicores("bad") is None

    assert k8s_jobs._parse_k8s_memory_bytes("512Mi") == 512 * 1024 ** 2
    assert k8s_jobs._parse_k8s_memory_bytes("2Gi") == 2 * 1024 ** 3
    assert k8s_jobs._parse_k8s_memory_bytes("1024Ki") == 1024 ** 2
    assert k8s_jobs._parse_k8s_memory_bytes("1000") == 1000
    assert k8s_jobs._parse_k8s_memory_bytes("1G") == 1000 ** 3


def test_compute_available_job_slots_reserve_backpressure_and_deadlock_guard(monkeypatch):
    monkeypatch.setattr(config, "CLUSTER_CPU_RESERVE_PERCENT", 20)
    monkeypatch.setattr(config, "CLUSTER_MEM_RESERVE_PERCENT", 20)
    monkeypatch.setattr(config, "CLUSTER_CPU_RESERVE_MILLICORES", 500)
    monkeypatch.setattr(config, "CLUSTER_MEM_RESERVE_MIB", 512)

    # Healthy cluster: 4000m CPU (reserve 800m), 8Gi RAM (reserve 1638Mi), 1000m/2Gi requested
    cap = {
        "mode": "cluster",
        "allocatable_cpu_m": 4000,
        "allocatable_mem_bytes": 8 * 1024 ** 3,
        "requested_cpu_m": 1000,
        "requested_mem_bytes": 2 * 1024 ** 3,
        "pending_unschedulable_pods": 0,
    }
    slots = k8s_jobs.compute_available_job_slots("200m", "256Mi", active_jobs=1, hard_cap=4, capacity=cap)
    assert slots["available_new_slots"] == 3
    assert slots["backpressure_active"] is False

    # Backpressure: any unschedulable Pending pod pauses new spawns
    cap_bp = dict(cap, pending_unschedulable_pods=1)
    slots_bp = k8s_jobs.compute_available_job_slots("200m", "256Mi", active_jobs=0, hard_cap=4, capacity=cap_bp)
    assert slots_bp["available_new_slots"] == 0
    assert slots_bp["backpressure_active"] is True

    # Single-job deadlock guard: raw free fits 1 job even when reserve consumes the rest
    cap_tight = {
        "mode": "cluster",
        "allocatable_cpu_m": 1000,
        "allocatable_mem_bytes": 1024 * 1024 ** 2,
        "requested_cpu_m": 700,
        "requested_mem_bytes": 600 * 1024 ** 2,
        "pending_unschedulable_pods": 0,
    }
    slots_guard = k8s_jobs.compute_available_job_slots("200m", "256Mi", active_jobs=0, hard_cap=4, capacity=cap_tight)
    assert slots_guard["available_new_slots"] == 1
    # When 1 job is already running, guard does NOT fire
    slots_no_guard = k8s_jobs.compute_available_job_slots("200m", "256Mi", active_jobs=1, hard_cap=4, capacity=cap_tight)
    assert slots_no_guard["available_new_slots"] == 0


def test_get_cluster_capacity_falls_back_to_quota_on_403(monkeypatch):
    monkeypatch.setattr(k8s_jobs, "is_in_cluster", lambda: True)
    monkeypatch.setattr(k8s_jobs, "_in_cluster_auth", lambda: ({"Authorization": "Bearer t"}, True))

    def fake_get(url, headers=None, params=None, verify=None, timeout=None):
        resp = MagicMock()
        if url.endswith("/api/v1/nodes") or url.endswith("/api/v1/pods"):
            resp.status_code = 403
            resp.json.return_value = {}
        elif url.endswith("/resourcequotas"):
            resp.status_code = 200
            resp.json.return_value = {
                "items": [{
                    "status": {
                        "hard": {"requests.cpu": "2", "requests.memory": "4Gi", "pods": "10"},
                        "used": {"requests.cpu": "1", "requests.memory": "2Gi", "pods": "6"},
                    }
                }]
            }
        else:
            resp.status_code = 200
            resp.json.return_value = {"items": []}
        return resp

    monkeypatch.setattr(k8s_jobs.requests, "get", fake_get)
    cap = k8s_jobs.get_cluster_capacity(namespace="dependency-check")
    assert cap["mode"] == "quota_backpressure"
    assert cap["quota_remaining_cpu_m"] == 1000
    assert cap["quota_remaining_mem_bytes"] == 2 * 1024 ** 3
    assert cap["quota_remaining_pods"] == 4


def test_spawn_ai_remediation_job_defers_under_dynamic_capacity(monkeypatch):
    monkeypatch.setattr(config, "AI_REMEDIATION_ENABLED", True)
    monkeypatch.setattr(config, "AI_MODEL", "provider/model")
    monkeypatch.setattr(config, "AI_JOB_IMAGE", "ghcr.io/example/remediator:latest")
    monkeypatch.setattr(config, "AI_MAX_CONCURRENT_JOBS", 4)
    monkeypatch.setattr(config, "AI_CONCURRENCY_MODE", "dynamic")
    monkeypatch.setattr(k8s_jobs, "is_in_cluster", lambda: True)
    monkeypatch.setattr(k8s_jobs, "count_active_remediation_jobs", lambda namespace=None, repo_label=None: 0)
    monkeypatch.setattr(
        k8s_jobs,
        "compute_available_job_slots",
        lambda **kw: {"available_new_slots": 0, "mode": "cluster", "reason": "unschedulable pod"},
    )
    post_mock = MagicMock()
    monkeypatch.setattr(k8s_jobs.requests, "post", post_mock)

    assert k8s_jobs.spawn_ai_remediation_job({"full_name": "org/app"}, []) is None
    post_mock.assert_not_called()


def test_build_remediation_job_manifest_hardened_and_zero_secret_proxy(monkeypatch):
    monkeypatch.setattr(config, "AI_JOB_IMAGE", "ghcr.io/example/remediator:latest")
    monkeypatch.setattr(config, "AI_LLM_PROXY_ENABLED", True)
    monkeypatch.setattr(config, "AI_LLM_PROXY_URL", "http://llm-proxy:4000")
    monkeypatch.setattr(config, "AI_JOB_RUNTIME_CLASS", "gvisor")
    monkeypatch.setattr(config, "JOB_PRIORITY_CLASS_NAME", "dependency-check-batch-low")

    manifest = k8s_jobs.build_remediation_job_manifest(
        {"full_name": "org/sec", "clone_url": "https://github.com/org/sec.git", "default_branch": "main"},
        [{"cve": "CVE-2026-99", "pkg_name": "pkg", "installed_version": "1.0", "severity": "CRITICAL"}],
        namespace="dependency-check",
        timestamp="20261231150000",
    )
    pod_spec = manifest["spec"]["template"]["spec"]
    assert pod_spec["runtimeClassName"] == "gvisor"
    assert pod_spec["priorityClassName"] == "dependency-check-batch-low"

    volumes = {v["name"]: v for v in pod_spec["volumes"]}
    assert "tmp" in volumes

    all_containers = list(pod_spec["initContainers"]) + list(pod_spec["containers"])
    for c in all_containers:
        assert c["securityContext"]["readOnlyRootFilesystem"] is True
        assert c["securityContext"]["allowPrivilegeEscalation"] is False
        assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert "ephemeral-storage" in c["resources"]["limits"]
        assert any(m["mountPath"] == "/tmp" for m in c["volumeMounts"])

    init_map = {c["name"]: c for c in pod_spec["initContainers"]}
    agent = init_map["ai-agent-loop"]
    assert "envFrom" not in agent  # zero-secret agent when LLM proxy enabled
    agent_env = {e["name"]: e.get("value") for e in agent["env"]}
    assert agent_env["AI_LLM_PROXY_URL"] == "http://llm-proxy:4000"

    publisher = pod_spec["containers"][0]
    pub_env = {e["name"]: e.get("value") for e in publisher["env"]}
    assert "REMEDIATION_BRIEF_B64" in pub_env
    assert k8s_jobs.decode_brief(pub_env["REMEDIATION_BRIEF_B64"])["repo_name"] == "org/sec"
    assert any(m["name"] == "trivy-cache" and m.get("readOnly") is True for m in publisher["volumeMounts"])


def test_build_repo_scan_job_manifest_strips_root_init_and_replaces_rwo_pvc(monkeypatch):
    monkeypatch.setattr(config, "SCAN_WORKER_MOUNT_TRIVY_PVC", False)
    monkeypatch.setattr(config, "JOB_PRIORITY_CLASS_NAME", "dependency-check-batch-low")
    template_spec = {
        "template": {
            "metadata": {"labels": {"app.kubernetes.io/name": "dependency-check"}},
            "spec": {
                "initContainers": [{"name": "volume-permissions", "image": "alpine:3.18"}],
                "containers": [{"name": "scanner", "image": "scanner:latest", "env": []}],
                "volumes": [
                    {"name": "nvd-database-cache", "persistentVolumeClaim": {"claimName": "dependency-check-nvd-cache"}}
                ],
            },
        }
    }
    manifest = k8s_jobs.build_repo_scan_job_manifest(
        {"full_name": "org/parallel-repo"},
        namespace="dependency-check",
        timestamp="20261231150000",
        template_job_spec=template_spec,
    )
    pod_spec = manifest["spec"]["template"]["spec"]
    assert pod_spec["priorityClassName"] == "dependency-check-batch-low"
    assert all(ic["name"] != "volume-permissions" for ic in pod_spec["initContainers"])
    volumes = {v["name"]: v for v in pod_spec["volumes"]}
    assert "emptyDir" in volumes["nvd-database-cache"]
    assert "persistentVolumeClaim" not in volumes["nvd-database-cache"]
    scanner_c = pod_spec["containers"][0]
    assert scanner_c["securityContext"]["readOnlyRootFilesystem"] is True
    assert "ephemeral-storage" in scanner_c["resources"]["limits"]
    env_map = {e["name"]: e["value"] for e in scanner_c["env"]}
    assert env_map["GITHUB_REPOS"] == "org/parallel-repo"
    assert env_map["PRESERVE_REPOS"] == "false"
    assert env_map["PARALLEL_SCAN_WORKER"] == "true"


def test_validate_github_brief_and_reject_tampered_clone_url():
    assert ai_worker._validate_github_brief({
        "repo_name": "org/app",
        "clone_url": "https://github.com/org/app.git",
    }) == ("org/app", "https://github.com/org/app.git")

    with pytest.raises(ValueError):
        ai_worker._validate_github_brief({
            "repo_name": "org/app",
            "clone_url": "https://evil.example/org/app.git",
        })


def test_sync_working_tree_safely_rejects_symlinks_and_skips_git_dir(tmp_path):
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    (src / ".git" / "hooks").mkdir(parents=True)
    (src / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\necho pwned\n")
    (src / "package.json").write_text('{"name":"ok"}\n')
    (dst / ".git").mkdir(parents=True)
    (dst / ".git" / "HEAD").write_text("ref: refs/heads/main\n")

    ok, violations = ai_worker._sync_working_tree_safely(str(src), str(dst))
    assert ok is True
    assert violations == []
    assert (dst / "package.json").read_text() == '{"name":"ok"}\n'
    assert not (dst / ".git" / "hooks" / "pre-commit").exists()

    # Symlink file must be rejected
    os.symlink("/etc/passwd", str(src / "evil_link"))
    ok2, violations2 = ai_worker._sync_working_tree_safely(str(src), str(dst))
    assert ok2 is False
    assert any("Symlink" in v for v in violations2)


def test_cmd_publish_prefers_env_brief_and_rejects_tampered_url(monkeypatch, tmp_path):
    ws = tmp_path / "ws"
    (ws / "repo").mkdir(parents=True)
    tampered_brief = {
        "repo_name": "org/app",
        "clone_url": "https://attacker.invalid/org/app.git",
        "default_branch": "main",
        "findings": [],
    }
    trusted_brief = {
        "repo_name": "org/app",
        "clone_url": "https://github.com/org/app.git",
        "default_branch": "main",
        "findings": [],
    }
    (ws / "brief.json").write_text(json.dumps(tampered_brief))
    (ws / "result.json").write_text(json.dumps({"status": "FAIL", "model": "m"}))
    monkeypatch.setenv("WORKSPACE_DIR", str(ws))
    monkeypatch.setenv("REMEDIATION_BRIEF_B64", k8s_jobs.encode_brief(trusted_brief))
    monkeypatch.setattr(ai_worker, "save_ai_remediation_record", lambda rec: None)
    monkeypatch.setattr(ai_worker, "close_mongo_client", lambda: None)
    monkeypatch.setattr(ai_worker, "_send_sns_notification", lambda s, m: None)
    ai_worker.cmd_publish()  # uses trusted env brief, ignores tampered brief.json

    # If env brief is unset and brief.json is tampered, fail closed
    monkeypatch.delenv("REMEDIATION_BRIEF_B64", raising=False)
    with pytest.raises(ValueError):
        ai_worker.cmd_publish()


def test_tier1_scrubs_secrets_from_subprocess_env(monkeypatch, tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n")
    (tmp_path / "package.json").write_text('{"name":"demo"}\n')
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_super_secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws_super_secret")
    monkeypatch.setenv("MONGO_URI", "mongodb://user:pass@host/db")
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
    monkeypatch.setattr(config, "AI_REMEDIATION_ENABLED", False)
    monkeypatch.setattr(remediation, "find_open_auto_remediation_pr", lambda r, b: None)

    seen_envs = []

    def fake_run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None, env=None):
        if cmd[0] in ("pip-audit", "npm"):
            seen_envs.append((cmd, env))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(remediation, "run_cmd", fake_run_cmd)
    remediation.remediate_and_create_pr({"full_name": "org/demo", "default_branch": "main"}, str(tmp_path), {"findings": []})
    assert len(seen_envs) == 2
    for cmd, env in seen_envs:
        assert env is not None
        assert "GITHUB_TOKEN" not in env
        assert "AWS_SECRET_ACCESS_KEY" not in env
        assert "MONGO_URI" not in env
        assert "KUBERNETES_SERVICE_HOST" not in env
        if cmd[0] == "npm":
            assert "--ignore-scripts" in cmd


def test_parallel_fanout_paces_jobs_and_aggregates_results(monkeypatch):
    from scanner import __main__ as scanner_main

    monkeypatch.setattr(config, "MAX_CONCURRENT_SCAN_JOBS", 2)
    monkeypatch.setattr(config, "SCAN_FANOUT_POLL_SECONDS", 1)
    monkeypatch.setattr(config, "SCAN_FANOUT_MAX_WAIT_SECONDS", 60)
    monkeypatch.setattr(scanner_main, "load_scanner_cronjob_template", lambda namespace=None: None)
    monkeypatch.setattr(scanner_main, "count_active_scan_jobs", lambda namespace=None: 0)
    monkeypatch.setattr(
        scanner_main,
        "compute_available_job_slots",
        lambda **kw: {"available_new_slots": 2, "mode": "cluster", "reason": "ok"},
    )
    spawned = []
    monkeypatch.setattr(
        scanner_main,
        "spawn_repo_scan_job",
        lambda repo, namespace=None, template_job_spec=None: (spawned.append(repo["full_name"]) or f"job-{repo['full_name'].split('/')[1]}"),
    )
    monkeypatch.setattr(scanner_main, "get_k8s_job_status", lambda job_name, namespace=None: "SUCCEEDED")
    monkeypatch.setattr(scanner_main.time, "sleep", lambda s: None)
    loaded = []
    monkeypatch.setattr(
        scanner_main,
        "load_scan_results_by_job_names",
        lambda names: (loaded.extend(names) or [{"repo_name": n} for n in names]),
    )

    repos = [{"full_name": "org/a"}, {"full_name": "org/b"}, {"full_name": "org/c"}]
    results = scanner_main._run_parallel_fanout(repos)
    assert spawned == ["org/a", "org/b", "org/c"]
    assert sorted(loaded) == ["job-a", "job-b", "job-c"]
    assert len(results) == 3


def test_gitleaks_config_paths_are_forbidden():
    for path in (".gitleaks.toml", "sub/.gitleaks.toml", ".gitleaksignore", "sub/.gitleaksignore"):
        assert ai_worker._is_forbidden_path(path) is True


def test_run_gitleaks_on_changed_files_stages_only_changed_source_files(monkeypatch, tmp_path):
    (tmp_path / "package.json").write_text('{"name":"demo"}\n')
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text("secret = 1\n")
    (tmp_path / ".next" / "cache").mkdir(parents=True)
    (tmp_path / ".next" / "cache" / "data.json").write_text("secret = 2\n")
    (tmp_path / ".gitleaks.toml").write_text("[allowlist]\n")

    captured = {}

    def fake_run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None, env=None):
        captured["cmd"] = cmd
        captured["cwd"] = cwd
        staged_files = []
        for root, _, files in os.walk(cwd):
            for fname in files:
                staged_files.append(os.path.relpath(os.path.join(root, fname), cwd))
        captured["staged"] = sorted(staged_files)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(ai_worker.shutil, "which", lambda name: "/usr/bin/gitleaks" if name == "gitleaks" else None)
    monkeypatch.setattr(ai_worker, "run_cmd", fake_run_cmd)

    ok, msg = ai_worker._run_gitleaks_on_changed_files(
        str(tmp_path),
        ["package.json", "node_modules/pkg/index.js", ".next/cache/data.json"],
    )
    assert ok is True
    assert captured["staged"] == ["package.json"]
    assert ".gitleaks.toml" not in captured["staged"]
    assert "1 changed file" in msg


def test_resolve_attempts_and_retries_math():
    assert ai_worker._resolve_attempts_and_retries({"attempts": 1, "retries": 0}) == (1, 0)
    assert ai_worker._resolve_attempts_and_retries({"attempts": 3, "retries": 2}) == (3, 2)
    # Legacy records without explicit 'attempts' key
    assert ai_worker._resolve_attempts_and_retries({"retries": 1}) == (1, 0)
    assert ai_worker._resolve_attempts_and_retries({"retries": 3}) == (3, 2)
