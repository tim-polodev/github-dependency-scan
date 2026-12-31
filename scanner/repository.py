"""
scanner.repository — Repository cloning, updating, and Trivy FS invocation.
"""
import os
import json
import shutil
import tempfile
import subprocess
import time

from scanner import config
from scanner.config import (
    PRESERVE_REPOS,
    DATA_DIR,
    TRIVY_CACHE_DIR,
    CMD_TIMEOUT_SECONDS,
)
from scanner.github import get_git_auth_env
from scanner.logging_setup import logger, StageLogCollector
from scanner.remediation import remediate_and_create_pr
from scanner.report import parse_report
from scanner.storage import get_repo_ai_settings, save_to_mongodb
from scanner.utils import redact_secrets, run_cmd

_GIT_TIMEOUT_SECONDS = 120


def _git_clone_with_retry(clone_url, dest_dir, repo_name, env, retries=3, timeout=_GIT_TIMEOUT_SECONDS):
    """Shallow-clone with low-speed stall detection and retry backoff."""
    cmd = [
        "git",
        "-c", "http.lowSpeedLimit=1024",
        "-c", "http.lowSpeedTime=30",
        "clone", "--depth", "1", "--single-branch", clone_url, dest_dir,
    ]
    for attempt in range(1, retries + 1):
        try:
            return run_cmd(cmd, timeout=timeout, env=env)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
            shutil.rmtree(dest_dir, ignore_errors=True)
            if attempt >= retries:
                raise
            logger.warning(
                f"[{repo_name}] git clone attempt {attempt}/{retries} failed ({redact_secrets(str(e))}); "
                f"retrying in {3 * attempt}s..."
            )
            time.sleep(3 * attempt)


def _get_writable_trivy_cache():
    """Return a writable Trivy cache dir (BoltDB requires O_RDWR even with --skip-db-update)."""
    src = TRIVY_CACHE_DIR
    dst = "/tmp/trivy-cache"
    if os.path.isdir(src):
        try:
            probe = os.path.join(src, ".write_test")
            with open(probe, "w") as f:
                f.write("")
            os.remove(probe)
            return src
        except OSError:
            src_db = os.path.join(src, "db")
            dst_db = os.path.join(dst, "db")
            if os.path.isdir(src_db) and not os.path.isdir(dst_db):
                os.makedirs(dst_db, exist_ok=True)
                shutil.copytree(src_db, dst_db, dirs_exist_ok=True)
            elif not os.path.isdir(dst_db):
                os.makedirs(dst, exist_ok=True)
                shutil.copytree(src, dst, dirs_exist_ok=True)
            return dst
    return src


def scan_repository(repo):
    """Clone, scan with Trivy FS, and parse results of a repository."""
    repo_name = repo['full_name']
    raw_clone_url = repo['clone_url']
    git_env = get_git_auth_env()
    repo_settings = get_repo_ai_settings(repo_name)
    stage_logs = {}

    # Determine directory for cloning
    is_temp_repo = not PRESERVE_REPOS
    if PRESERVE_REPOS:
        repos_base_dir = os.path.join(DATA_DIR, "repos")
        temp_dir = os.path.join(repos_base_dir, repo_name)
    else:
        temp_dir = tempfile.mkdtemp()

    report_dir = tempfile.mkdtemp()
    default_branch = repo.get('default_branch', 'main')

    try:
        with StageLogCollector(max_chars=config.MAX_STAGE_LOG_CHARS) as clone_stage:
            repo_dir_exists = os.path.exists(temp_dir) and os.path.exists(os.path.join(temp_dir, ".git"))
            if PRESERVE_REPOS and repo_dir_exists:
                logger.info(f"Using preserved repository directory for {repo_name}. Updating...")
                try:
                    run_cmd(["git", "remote", "set-url", "origin", raw_clone_url], cwd=temp_dir, timeout=_GIT_TIMEOUT_SECONDS)
                    run_cmd(["git", "reset", "--hard"], cwd=temp_dir, timeout=_GIT_TIMEOUT_SECONDS)
                    run_cmd(["git", "clean", "-fdx"], cwd=temp_dir, timeout=_GIT_TIMEOUT_SECONDS)
                    run_cmd(["git", "checkout", default_branch], cwd=temp_dir, timeout=_GIT_TIMEOUT_SECONDS)
                    run_cmd(
                        ["git", "fetch", "origin", default_branch, "--depth", "1"],
                        cwd=temp_dir,
                        timeout=_GIT_TIMEOUT_SECONDS,
                        env=git_env,
                    )
                    run_cmd(
                        ["git", "reset", "--hard", f"origin/{default_branch}"],
                        cwd=temp_dir,
                        timeout=_GIT_TIMEOUT_SECONDS,
                    )
                except Exception as e:
                    logger.warning(
                        f"Failed to update preserved repository for {repo_name}: {str(e)}. Re-cloning..."
                    )
                    shutil.rmtree(temp_dir, ignore_errors=True)
                    repo_dir_exists = False

            if not PRESERVE_REPOS or not repo_dir_exists:
                logger.info(f"Cloning {repo_name}...")
                if PRESERVE_REPOS:
                    os.makedirs(os.path.dirname(temp_dir), exist_ok=True)
                _git_clone_with_retry(raw_clone_url, temp_dir, repo_name, env=git_env)
        stage_logs["clone"] = clone_stage.to_dict(redact_fn=redact_secrets)

        report_data = None
        report = None
        with StageLogCollector(max_chars=config.MAX_STAGE_LOG_CHARS) as scan_stage:
            logger.info(f"Running Trivy FS scan on {repo_name}...")
            report_file = os.path.join(report_dir, "trivy-report.json")
            cache_dir = _get_writable_trivy_cache()
            cmd = [
                "trivy", "fs",
                "--scanners", "vuln",
                "--format", "json",
                "--output", report_file,
                "--cache-dir", cache_dir,
                "--skip-db-update",
                "--quiet",
                "--skip-dirs", "node_modules,.venv,venv,dist,build,.git,.scanner_venv",
                "--skip-files", "*.tar,*.tar.gz,*.tgz,*.zip",
                temp_dir,
            ]

            run_cmd(cmd, capture=False, timeout=CMD_TIMEOUT_SECONDS)

            if not os.path.exists(report_file):
                logger.warning(f"No report file generated for {repo_name}")
                scan_stage.set_status("FAILED")
                stage_logs["trivy_scan"] = scan_stage.to_dict(redact_fn=redact_secrets)
                return None

            with open(report_file, 'r') as f:
                report_data = json.load(f)

            report = parse_report(
                repo_name,
                report_data,
                severity_threshold=repo_settings.get("severity_threshold"),
            )
        stage_logs["trivy_scan"] = scan_stage.to_dict(redact_fn=redact_secrets)

        if report:
            has_high_or_critical = any(
                f.get("severity") in ["HIGH", "CRITICAL"] for f in report.get("findings", [])
            )
            skip_remediation = (
                os.getenv("SKIP_REMEDIATION", "").lower() == "true" or bool(config.SKIP_REMEDIATION)
            )
            try:
                with StageLogCollector(max_chars=config.MAX_STAGE_LOG_CHARS) as rem_stage:
                    if skip_remediation:
                        logger.info(
                            f"[{repo_name}] SKIP_REMEDIATION is enabled; skipping auto-remediation."
                        )
                        rem_stage.set_status("SKIPPED")
                    elif has_high_or_critical:
                        logger.info(f"[{repo_name}] HIGH/CRITICAL vulnerabilities found. Running auto-remediation...")
                        remediation_info = remediate_and_create_pr(
                            repo,
                            temp_dir,
                            report,
                            raw_report_data=report_data,
                            repo_settings=repo_settings,
                        )
                        if remediation_info:
                            report["remediation"] = remediation_info
                    else:
                        logger.info(f"[{repo_name}] No HIGH/CRITICAL vulnerabilities found; skipping remediation.")
                        rem_stage.set_status("SKIPPED")
                stage_logs["tier1_remediation"] = rem_stage.to_dict(redact_fn=redact_secrets)
            finally:
                report["stage_logs"] = stage_logs
                report["trigger_mode"] = os.getenv("SCAN_TRIGGER_MODE") or config.SCAN_TRIGGER_MODE
                report["job_name"] = os.getenv("SCAN_JOB_NAME") or config.SCAN_JOB_NAME
                save_to_mongodb(report)
        return report

    except subprocess.TimeoutExpired:
        logger.error(f"Scan timed out for {repo_name}")
        return None
    except subprocess.CalledProcessError as e:
        logger.error(f"Command failure during scan of {repo_name}: {str(e)}")
        return None
    except Exception as e:
        logger.error(f"Unexpected error scanning {repo_name}: {str(e)}")
        return None
    finally:
        if is_temp_repo:
            shutil.rmtree(temp_dir, ignore_errors=True)
        shutil.rmtree(report_dir, ignore_errors=True)
