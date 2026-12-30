"""
scanner.repository — Repository cloning, updating, and Trivy FS invocation.
"""
import os
import json
import shutil
import tempfile
import subprocess

from scanner.config import (
    PRESERVE_REPOS,
    DATA_DIR,
    TRIVY_CACHE_DIR,
    CMD_TIMEOUT_SECONDS,
)
from scanner.github import get_git_auth_env
from scanner.logging_setup import logger
from scanner.remediation import remediate_and_create_pr
from scanner.report import parse_report
from scanner.storage import save_to_mongodb
from scanner.utils import run_cmd

_GIT_TIMEOUT_SECONDS = 120


def scan_repository(repo):
    """Clone, scan with Trivy FS, and parse results of a repository."""
    repo_name = repo['full_name']
    raw_clone_url = repo['clone_url']
    git_env = get_git_auth_env()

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
            run_cmd(
                ["git", "clone", "--depth", "1", raw_clone_url, temp_dir],
                timeout=_GIT_TIMEOUT_SECONDS,
                env=git_env,
            )

        logger.info(f"Running Trivy FS scan on {repo_name}...")
        report_file = os.path.join(report_dir, "trivy-report.json")
        cmd = [
            "trivy", "fs",
            "--scanners", "vuln",
            "--format", "json",
            "--output", report_file,
            "--cache-dir", TRIVY_CACHE_DIR,
            "--skip-db-update",
            "--quiet",
            "--skip-dirs", "node_modules,.venv,venv,dist,build,.git,.scanner_venv",
            "--skip-files", "*.tar,*.tar.gz,*.tgz,*.zip",
            temp_dir,
        ]

        run_cmd(cmd, capture=False, timeout=CMD_TIMEOUT_SECONDS)

        if not os.path.exists(report_file):
            logger.warning(f"No report file generated for {repo_name}")
            return None

        with open(report_file, 'r') as f:
            report_data = json.load(f)

        report = parse_report(repo_name, report_data)
        if report:
            has_high_or_critical = any(
                f.get("severity") in ["HIGH", "CRITICAL"] for f in report.get("findings", [])
            )
            try:
                if has_high_or_critical:
                    logger.info(f"[{repo_name}] HIGH/CRITICAL vulnerabilities found. Running auto-remediation...")
                    remediation_info = remediate_and_create_pr(repo, temp_dir, report, raw_report_data=report_data)
                    if remediation_info:
                        report["remediation"] = remediation_info
            finally:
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
