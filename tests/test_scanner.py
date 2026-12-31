import os
import subprocess
from unittest.mock import MagicMock

import pytest

# Ensure scanner.config can import without real credentials
os.environ.setdefault("GITHUB_TOKEN", "ghp_test_token_1234567890")
os.environ.setdefault("AWS_SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123456789012:test")

from scanner import github, logging_setup, remediation, report, utils


def test_parse_report_trivy_filters_dedups_and_extracts_cvss():
    raw = {
        "Results": [
            {
                "Target": "package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "lodash",
                        "InstalledVersion": "4.17.20",
                        "Severity": "CRITICAL",
                        "Description": "A" * 300,
                        "CVSS": {
                            "ghsa": {"V3Score": 8.1},
                            "nvd": {"V3Score": 9.8},
                        },
                    },
                    # Duplicate entry should be ignored
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "lodash",
                        "InstalledVersion": "4.17.20",
                        "Severity": "CRITICAL",
                        "Description": "Duplicate",
                        "CVSS": {"nvd": {"V3Score": 9.8}},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-0002",
                        "PkgName": "requests",
                        "InstalledVersion": "2.25.0",
                        "Severity": "HIGH",
                        "Title": "Short title fallback",
                        "CVSS": {"ghsa": {"V3Score": 7.5}},
                    },
                    # Below default HIGH threshold
                    {
                        "VulnerabilityID": "CVE-2024-0003",
                        "PkgName": "minor-pkg",
                        "InstalledVersion": "1.0.0",
                        "Severity": "LOW",
                        "Description": "Should be filtered out",
                    },
                    # UNKNOWN maps to UNSPECIFIED (filtered out under HIGH)
                    {
                        "VulnerabilityID": "CVE-2024-0004",
                        "PkgName": "mystery",
                        "InstalledVersion": "0.1.0",
                        "Severity": "UNKNOWN",
                        "Description": "Unknown severity",
                    },
                ],
            }
        ]
    }

    parsed = report.parse_report("owner/repo", raw)
    assert parsed["repo_name"] == "owner/repo"
    assert len(parsed["findings"]) == 2
    assert parsed["severity_breakdown"]["CRITICAL"] == 1
    assert parsed["severity_breakdown"]["HIGH"] == 1
    assert parsed["severity_breakdown"]["LOW"] == 0

    first = parsed["findings"][0]
    assert first["cve"] == "CVE-2024-0001"
    assert first["dependency"] == "lodash@4.17.20 (package-lock.json)"
    assert first["cvssv3_score"] == 9.8
    assert first["description"].endswith("...")
    assert len(first["description"]) == 253

    second = parsed["findings"][1]
    assert second["cve"] == "CVE-2024-0002"
    assert second["cvssv3_score"] == 7.5
    assert second["description"] == "Short title fallback"


def test_parse_report_empty_and_unknown_under_low_threshold(monkeypatch):
    assert report.parse_report("owner/empty", {})["findings"] == []
    monkeypatch.setattr(report, "SEVERITY_THRESHOLD", "INFO")
    parsed = report.parse_report(
        "owner/repo",
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-9999",
                            "PkgName": "pkg",
                            "InstalledVersion": "1.2.3",
                            "Severity": "UNKNOWN",
                        }
                    ],
                }
            ]
        },
    )
    assert parsed["severity_breakdown"]["UNSPECIFIED"] == 1
    assert parsed["findings"][0]["severity"] == "UNSPECIFIED"
    assert parsed["findings"][0]["cvssv3_score"] == 0.0


def test_redact_secrets_masks_tokens_and_flags(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_super_secret_abc")
    sample = (
        "git clone https://x-access-token:ghp_super_secret_abc@github.com/org/repo.git "
        "--nvdApiKey secret123 --token tok456"
    )
    masked = utils.redact_secrets(sample)
    assert "ghp_super_secret_abc" not in masked
    assert "secret123" not in masked
    assert "tok456" not in masked
    assert "x-access-token:***" in masked
    assert "--nvdApiKey ***" in masked
    assert "--token ***" in masked


def test_run_cmd_timeout_handling(monkeypatch):
    def fake_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", fake_timeout)

    res = utils.run_cmd(["sleep", "999"], check=False, timeout=1)
    assert res.returncode == 124
    assert "timed out" in res.stderr.lower()

    with pytest.raises(subprocess.TimeoutExpired):
        utils.run_cmd(["sleep", "999"], check=True, timeout=1)

    with pytest.raises(subprocess.TimeoutExpired) as exc_info:
        utils.run_cmd(
            ["git", "push", "https://x-access-token:ghp_secret_abc@github.com/org/repo.git"],
            check=True,
            timeout=1,
        )
    assert "ghp_secret_abc" not in str(exc_info.value)


def test_validate_node_version_rejects_injection():
    assert remediation.validate_node_version("20") is True
    assert remediation.validate_node_version("v20.11.1") is True
    assert remediation.validate_node_version("18.19") is True
    assert remediation.validate_node_version("20; rm -rf /") is False
    assert remediation.validate_node_version("$(whoami)") is False
    assert remediation.validate_node_version("20 && id") is False
    assert remediation.validate_node_version("") is False


def test_filter_remediation_files_allows_only_dependency_files():
    porcelain = "\n".join(
        [
            " M requirements.txt",
            " M frontend/package-lock.json",
            " M frontend/package.json",
            "?? random_debug.log",
            " M src/app.py",
            " M apps/web/pnpm-lock.yaml",
            "R  old.txt -> requirements-prod.txt",
        ]
    )
    allowed = remediation.filter_remediation_files(porcelain)
    assert allowed == [
        "requirements.txt",
        "frontend/package-lock.json",
        "frontend/package.json",
        "apps/web/pnpm-lock.yaml",
        "requirements-prod.txt",
    ]


def test_remediate_short_circuits_when_pr_exists(monkeypatch, tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.25.0\n")
    (tmp_path / "package.json").write_text('{"name":"demo"}\n')

    run_cmd_mock = MagicMock()
    monkeypatch.setattr(remediation, "run_cmd", run_cmd_mock)
    monkeypatch.setattr(
        remediation,
        "find_open_auto_remediation_pr",
        lambda repo_name, base_branch: {"number": 42, "html_url": "https://github.com/o/r/pull/42"},
    )

    remediation.remediate_and_create_pr(
        {"full_name": "owner/repo", "default_branch": "main"},
        str(tmp_path),
        {"findings": []},
    )
    run_cmd_mock.assert_not_called()


def test_fetch_repositories_skips_archived_and_forked(monkeypatch):
    pages = [
        [
            {"full_name": "u/active", "archived": False, "fork": False},
            {"full_name": "u/old", "archived": True, "fork": False},
            {"full_name": "u/forked", "archived": False, "fork": True},
        ],
        [],
    ]
    call_idx = {"i": 0}

    def fake_get(url, headers=None, params=None, timeout=None):
        assert timeout is not None
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = pages[call_idx["i"]]
        call_idx["i"] += 1
        return resp

    monkeypatch.setattr(github, "GITHUB_REPOS", "")
    monkeypatch.setattr(github, "GITHUB_ORG", "")
    monkeypatch.setattr(github, "GITHUB_USER", "u")
    monkeypatch.setattr(github, "SKIP_ARCHIVED_REPOS", True)
    monkeypatch.setattr(github, "SKIP_FORKED_REPOS", True)
    dummy_session = MagicMock()
    dummy_session.get = fake_get
    monkeypatch.setattr(github, "get_github_session", lambda: dummy_session)

    repos = github.fetch_repositories()
    assert [r["full_name"] for r in repos] == ["u/active"]


def test_create_github_session_configures_retries():
    session = github.create_github_session()
    https_adapter = session.get_adapter("https://api.github.com")
    http_adapter = session.get_adapter("http://api.github.com")
    assert https_adapter.max_retries.connect >= 3
    assert https_adapter.max_retries.status >= 3
    assert http_adapter.max_retries.connect >= 3
    assert http_adapter.max_retries.status >= 3


def test_github_post_with_connect_retry(monkeypatch):
    import requests as req

    monkeypatch.setattr(github.time, "sleep", lambda s: None)

    calls = {"connect": 0, "read": 0}

    def fake_post_connect(url, headers=None, json=None, timeout=None):
        calls["connect"] += 1
        if calls["connect"] == 1:
            raise req.exceptions.ConnectTimeout("connect timeout")
        resp = MagicMock()
        resp.status_code = 201
        return resp

    monkeypatch.setattr(github.requests, "post", fake_post_connect)
    res = github.github_post_with_connect_retry("https://api.github.com/test", json={}, retries=2)
    assert res.status_code == 201
    assert calls["connect"] == 2

    def fake_post_read(url, headers=None, json=None, timeout=None):
        calls["read"] += 1
        raise req.exceptions.ReadTimeout("read timeout")

    monkeypatch.setattr(github.requests, "post", fake_post_read)
    with pytest.raises(req.exceptions.ReadTimeout):
        github.github_post_with_connect_retry("https://api.github.com/test", json={}, retries=2)
    assert calls["read"] == 1


def test_get_git_auth_env_uses_extraheader_without_raw_token(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_super_secret_token_xyz")
    monkeypatch.delenv("GIT_CONFIG_COUNT", raising=False)
    env = github.get_git_auth_env({})
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_COUNT"] == "1"
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    assert env["GIT_CONFIG_VALUE_0"].startswith("AUTHORIZATION: basic ")
    assert "ghp_super_secret_token_xyz" not in env["GIT_CONFIG_VALUE_0"]


def test_get_bounded_logs_truncates_and_keeps_tail():
    logging_setup.log_buffer.truncate(0)
    logging_setup.log_buffer.seek(0)
    logging_setup.log_buffer.write("HEAD-" * 100 + "TAIL_END")
    bounded = logging_setup.get_bounded_logs(max_chars=120)
    assert len(bounded) <= 120
    assert "truncated" in bounded
    assert bounded.endswith("TAIL_END")


def test_storage_persists_remediation_and_execution_summary(monkeypatch):
    from scanner import storage

    inserted = {}

    class DummyCollection:
        def insert_one(self, doc):
            inserted[self.name] = doc

        def __init__(self, name):
            self.name = name

    class DummyClient:
        def __getitem__(self, db_name):
            return {
                storage.MONGO_COLLECTION: DummyCollection("scan_results"),
                storage.MONGO_LOGS_COLLECTION: DummyCollection("execution_logs"),
            }

    monkeypatch.setattr(storage, "MONGO_URI", "mongodb://example:27017/db")
    monkeypatch.setattr(storage, "_get_mongo_client", lambda: DummyClient())

    storage.save_to_mongodb({
        "repo_name": "org/app",
        "findings": [{"cve": "CVE-1"}],
        "severity_breakdown": {"HIGH": 1},
        "remediation": {"action": "ai_job_spawned", "job_name": "ai-fix-app"},
    })
    assert inserted["scan_results"]["remediation"]["action"] == "ai_job_spawned"

    storage.save_execution_logs(
        "2026-12-30T00:00:00Z",
        "SUCCESS",
        summary={"repos_scanned": 3, "repos_vulnerable": 1, "total_vulnerabilities": 2, "ai_jobs_spawned": 1},
    )
    assert inserted["execution_logs"]["repos_scanned"] == 3
    assert inserted["execution_logs"]["ai_jobs_spawned"] == 1
    assert isinstance(inserted["execution_logs"]["duration_seconds"], float)


def test_git_clone_with_retry_recovers_from_timeout(monkeypatch, tmp_path):
    from scanner import repository

    monkeypatch.setattr(repository.time, "sleep", lambda s: None)
    dest = tmp_path / "repo"
    attempts = {"n": 0}

    def fake_run_cmd(cmd, cwd=None, check=True, capture=True, timeout=None, env=None):
        attempts["n"] += 1
        assert "http.lowSpeedLimit=1024" in cmd
        assert "http.lowSpeedTime=30" in cmd
        if attempts["n"] == 1:
            dest.mkdir(parents=True, exist_ok=True)
            (dest / "partial").write_text("stale")
            raise subprocess.TimeoutExpired(cmd, timeout)
        assert not dest.exists(), "partial clone dir must be cleaned before retry"
        dest.mkdir(parents=True, exist_ok=True)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(repository, "run_cmd", fake_run_cmd)
    repository._git_clone_with_retry("https://github.com/org/repo.git", str(dest), "org/repo", env={})
    assert attempts["n"] == 2
    assert dest.exists()


def test_main_exits_nonzero_when_all_repo_scans_fail(monkeypatch):
    from scanner import __main__ as scanner_main

    monkeypatch.setattr(scanner_main, "validate_scanner_config", lambda: None)
    monkeypatch.setattr(scanner_main, "reconcile_oomkilled_remediation_jobs", lambda: None)
    monkeypatch.setattr(
        scanner_main,
        "fetch_repositories",
        lambda: [{"full_name": "org/repo", "clone_url": "https://github.com/org/repo.git"}],
    )
    monkeypatch.setattr(scanner_main, "run_cmd", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""))
    monkeypatch.setattr(scanner_main, "scan_repository", lambda repo: None)
    monkeypatch.setattr(scanner_main, "send_alert", lambda res: None)
    monkeypatch.setattr(scanner_main, "close_mongo_client", lambda: None)

    saved = {}
    monkeypatch.setattr(
        scanner_main,
        "save_execution_logs",
        lambda start, status, summary=None: saved.update({"status": status, "summary": summary}),
    )

    with pytest.raises(SystemExit) as exc:
        scanner_main.main()
    assert exc.value.code == 1
    assert saved["status"] == "FAILED"
