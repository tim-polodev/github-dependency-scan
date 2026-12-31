"""
scanner.remediation — Tier-1 deterministic remediation + Tier-2 AI Job handoff.
"""
import datetime
import fnmatch
import json
import os
import re
import subprocess
import tempfile

import requests

from scanner import config
from scanner.config import (
    FIX_BREAKING_CHANGES,
    CMD_TIMEOUT_SECONDS,
    HTTP_TIMEOUT_SECONDS,
    TRIVY_CACHE_DIR,
)
from scanner.github import (
    find_open_auto_remediation_pr,
    get_git_auth_env,
    get_github_headers,
    get_github_session,
    github_post_with_connect_retry,
)
from scanner.k8s_jobs import spawn_ai_remediation_job
from scanner.logging_setup import logger
from scanner.report import parse_trivy_detailed
from scanner.utils import run_cmd

_GIT_TIMEOUT_SECONDS = 120
_NODE_VERSION_RE = re.compile(r"^v?[0-9]+(\.[0-9]+){0,2}$")
_ALLOWED_DEPENDENCY_PATTERNS = (
    "requirements*.txt",
    "pyproject.toml",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "npm-shrinkwrap.json",
)


_SCRUBBED_ENV_KEYS = (
    "PATH",
    "HOME",
    "TMPDIR",
    "PIP_NO_CACHE_DIR",
    "NPM_CONFIG_CACHE",
    "NODE_OPTIONS",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)


def _build_scrubbed_tool_env():
    """Return a minimal env dict stripped of cloud, GitHub, Mongo, and K8s secrets."""
    return {k: os.environ[k] for k in _SCRUBBED_ENV_KEYS if k in os.environ}


# ── Helpers ───────────────────────────────────────────────────────────────────

def validate_node_version(version):
    """Return True if version matches a safe numeric semver string."""
    if not version:
        return False
    return bool(_NODE_VERSION_RE.match(version.strip()))


def get_node_version(repo_dir):
    """Detect Node.js version from .nvmrc or .node-version if safe."""
    for filename in (".nvmrc", ".node-version"):
        path = os.path.join(repo_dir, filename)
        if os.path.exists(path):
            try:
                with open(path, 'r') as f:
                    version = f.read().strip()
                if version:
                    if validate_node_version(version):
                        return version
                    logger.warning(f"Ignoring invalid Node.js version string in {filename}")
                    return None
            except Exception:
                pass
    return None


def filter_remediation_files(porcelain_output):
    """Extract only allowed dependency/lock file paths from `git status --porcelain` output."""
    matched = []
    for raw_line in (porcelain_output or "").splitlines():
        if len(raw_line) < 4:
            continue
        file_path = raw_line[3:].strip()
        if " -> " in file_path:
            file_path = file_path.split(" -> ", 1)[1].strip()
        file_path = file_path.strip('"')
        basename = os.path.basename(file_path)
        if any(fnmatch.fnmatch(basename, pat) for pat in _ALLOWED_DEPENDENCY_PATTERNS):
            matched.append(file_path)
    return matched


def _rescan_remaining_detailed(repo_dir, ignore_unfixed=None):
    """Re-scan repo_dir with Trivy FS and return remaining HIGH/CRITICAL detailed findings."""
    ignore = config.AI_IGNORE_UNFIXED if ignore_unfixed is None else ignore_unfixed
    with tempfile.TemporaryDirectory() as tmp_dir:
        report_file = os.path.join(tmp_dir, "trivy-rescan.json")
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
            repo_dir,
        ]
        run_cmd(cmd, capture=False, timeout=CMD_TIMEOUT_SECONDS)
        if not os.path.exists(report_file):
            return None
        with open(report_file, "r") as f:
            rescan_data = json.load(f)
        return parse_trivy_detailed(rescan_data, min_severity="HIGH", ignore_unfixed=ignore)


# ── Main remediation entry point ──────────────────────────────────────────────

def remediate_and_create_pr(
    repo,
    temp_dir,
    report,
    raw_report_data=None,
    repo_settings=None,
    force_new_pr=None,
):
    """Run Tier-1 deterministic remediation; escalate to Tier-2 AI Job if CVEs remain."""
    repo_name = repo['full_name']
    default_branch = repo.get('default_branch', 'main')
    settings = repo_settings if isinstance(repo_settings, dict) else {}

    if force_new_pr is not None:
        effective_force_new_pr = bool(force_new_pr)
    else:
        effective_force_new_pr = (
            os.getenv("FORCE_NEW_PR", "").lower() == "true" or bool(config.FORCE_NEW_PR)
        )

    effective_fix_breaking = (
        bool(settings["fix_breaking_changes"])
        if settings.get("fix_breaking_changes") is not None
        else FIX_BREAKING_CHANGES
    )
    effective_ai_enabled = (
        bool(settings["ai_remediation_enabled"])
        if settings.get("ai_remediation_enabled") is not None
        else config.AI_REMEDIATION_ENABLED
    )
    effective_ignore_unfixed = (
        bool(settings["ai_ignore_unfixed"])
        if settings.get("ai_ignore_unfixed") is not None
        else config.AI_IGNORE_UNFIXED
    )

    # 1. Check for an existing open auto-remediation PR BEFORE doing expensive work
    if not effective_force_new_pr:
        existing_pr = find_open_auto_remediation_pr(repo_name, default_branch)
        if existing_pr:
            logger.info(
                f"[{repo_name}] An auto-remediation PR (#{existing_pr['number']}, "
                f"{existing_pr['html_url']}) is still open/not merged. "
                f"Skipping remediation and duplicate PR creation."
            )
            return {
                "action": "existing_pr",
                "pr_url": existing_pr["html_url"],
                "pr_number": existing_pr["number"],
            }
    else:
        logger.info(
            f"[{repo_name}] FORCE_NEW_PR enabled (confirmed manual PR request); "
            f"bypassing duplicate open-PR check."
        )

    # 2. Run ecosystem-specific deterministic remediation tools (Tier 1)
    tier1_actions = []
    tool_env = _build_scrubbed_tool_env()
    req_file = os.path.join(temp_dir, "requirements.txt")
    if os.path.exists(req_file):
        logger.info(f"[{repo_name}] Running pre-installed pip-audit --fix...")
        tier1_actions.append("pip-audit --fix")
        try:
            run_cmd(
                ["pip-audit", "-r", "requirements.txt", "--fix"],
                cwd=temp_dir,
                check=False,
                timeout=CMD_TIMEOUT_SECONDS,
                env=tool_env,
            )
        except Exception as e:
            logger.error(f"[{repo_name}] Failed to run pip-audit remediation: {str(e)}")

    package_file = os.path.join(temp_dir, "package.json")
    if os.path.exists(package_file):
        node_ver = get_node_version(temp_dir)
        if node_ver:
            logger.info(
                f"[{repo_name}] Detected Node.js version {node_ver} in repo config; "
                f"running npm audit fix with container Node 22 runtime."
            )
        npm_cmd = ["npm", "audit", "fix", "--ignore-scripts"]
        if os.path.isfile(os.path.join(temp_dir, "package-lock.json")):
            npm_cmd.append("--package-lock-only")
        if effective_fix_breaking:
            npm_cmd.append("--force")
        npm_cmd_str = " ".join(npm_cmd)
        logger.info(f"[{repo_name}] Found package.json. Running {npm_cmd_str}...")
        tier1_actions.append(npm_cmd_str)
        try:
            run_cmd(
                npm_cmd,
                cwd=temp_dir,
                check=False,
                timeout=CMD_TIMEOUT_SECONDS,
                env=tool_env,
            )
        except Exception as e:
            logger.error(f"[{repo_name}] Failed to run {npm_cmd_str}: {str(e)}")

    # 3. Check if allowed dependency/lock files changed
    try:
        status_res = run_cmd(
            ["git", "status", "--porcelain"],
            cwd=temp_dir,
            timeout=_GIT_TIMEOUT_SECONDS,
        )
        changed_files = filter_remediation_files(status_res.stdout)

        # 4. If Tier-2 AI remediation is enabled, re-scan with Trivy before opening a Tier-1 PR
        if effective_ai_enabled:
            remaining = None
            try:
                if settings.get("ai_ignore_unfixed") is not None:
                    remaining = _rescan_remaining_detailed(
                        temp_dir,
                        ignore_unfixed=effective_ignore_unfixed,
                    )
                else:
                    remaining = _rescan_remaining_detailed(temp_dir)
            except Exception as e:
                logger.warning(f"[{repo_name}] Tier-1 Trivy re-scan failed: {str(e)}")
            if remaining is None and raw_report_data is not None:
                remaining = parse_trivy_detailed(
                    raw_report_data,
                    min_severity="HIGH",
                    ignore_unfixed=effective_ignore_unfixed,
                )

            if remaining:
                summary = (
                    f"Tier-1 ({', '.join(tier1_actions) or 'none'}) left "
                    f"{len(remaining)} HIGH/CRITICAL vulnerabilities unresolved."
                )
                logger.info(f"[{repo_name}] {summary} Spawning Tier-2 AI remediation Job...")
                if settings:
                    job_name = spawn_ai_remediation_job(
                        repo,
                        remaining,
                        tier1_summary=summary,
                        repo_settings=settings,
                    )
                else:
                    job_name = spawn_ai_remediation_job(repo, remaining, tier1_summary=summary)
                if job_name:
                    return {"action": "ai_job_spawned", "job_name": job_name}
                return None

        if not changed_files:
            logger.info(
                f"[{repo_name}] No dependency files were modified during remediation. "
                f"Skipping branch push and PR creation."
            )
            return

        logger.info(
            f"[{repo_name}] Dependency changes detected ({', '.join(changed_files)}). "
            f"Preparing commit and pull request..."
        )

        # Get last commit SHA before checkout and commit
        last_commit_sha = None
        try:
            sha_res = run_cmd(
                ["git", "rev-parse", "HEAD"],
                cwd=temp_dir,
                timeout=_GIT_TIMEOUT_SECONDS,
            )
            last_commit_sha = sha_res.stdout.strip()
        except Exception as e:
            logger.warning(f"[{repo_name}] Failed to get HEAD commit SHA: {str(e)}")

        # 5. Create branch and stage ONLY allowed dependency files
        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
        branch_name = f"dependency-check/auto-remediations-{timestamp}"

        run_cmd(["git", "config", "user.name", "Dependency-Check Bot"], cwd=temp_dir, timeout=_GIT_TIMEOUT_SECONDS)
        run_cmd(
            ["git", "config", "user.email", "dependency-check-bot@users.noreply.github.com"],
            cwd=temp_dir,
            timeout=_GIT_TIMEOUT_SECONDS,
        )

        run_cmd(["git", "checkout", "-b", branch_name], cwd=temp_dir, timeout=_GIT_TIMEOUT_SECONDS)
        run_cmd(["git", "add", "--", *changed_files], cwd=temp_dir, timeout=_GIT_TIMEOUT_SECONDS)
        run_cmd(
            ["git", "commit", "-m", "security: auto-remediate high/critical dependencies"],
            cwd=temp_dir,
            timeout=_GIT_TIMEOUT_SECONDS,
        )

        # 6. Push to remote
        logger.info(f"[{repo_name}] Pushing branch {branch_name} to remote...")
        run_cmd(
            ["git", "push", "origin", branch_name],
            cwd=temp_dir,
            timeout=_GIT_TIMEOUT_SECONDS,
            env=get_git_auth_env(),
        )

        # 7. Create Pull Request via GitHub API
        headers = get_github_headers()

        findings_list = []
        for finding in report.get("findings", []):
            if finding.get("severity") in ["HIGH", "CRITICAL"]:
                findings_list.append(
                    f"- **{finding.get('cve')}** ({finding.get('severity')}): "
                    f"`{finding.get('dependency')}` - {finding.get('description')}"
                )
        findings_body = "\n".join(findings_list)

        npm_fix_cmd = "npm audit fix --force" if effective_fix_breaking else "npm audit fix"
        pr_body = (
            f"This is an automated pull request to remediate HIGH/CRITICAL dependency vulnerabilities "
            f"found during the daily dependency scan.\n\n"
            f"### Discovered Vulnerabilities:\n{findings_body}\n\n"
            f"### Remediation Actions Applied:\n"
            f"- Checked for and applied ecosystem security updates (e.g. `pip-audit --fix` or `{npm_fix_cmd}`).\n\n"
            f"Please review and merge these changes."
        )

        pr_payload = {
            "title": "security: auto-remediate high/critical dependency vulnerabilities",
            "head": branch_name,
            "base": default_branch,
            "body": pr_body
        }

        pulls_url = f"https://api.github.com/repos/{repo_name}/pulls"
        pr_res = github_post_with_connect_retry(
            pulls_url,
            headers=headers,
            json=pr_payload,
            timeout=HTTP_TIMEOUT_SECONDS,
        )

        if pr_res.status_code != 201:
            logger.error(f"[{repo_name}] Failed to create Pull Request: {pr_res.status_code} - {pr_res.text}")
            return

        pr_data = pr_res.json()
        pr_number = pr_data["number"]
        pr_url = pr_data["html_url"]
        pr_author = (pr_data.get("user") or {}).get("login")
        logger.info(f"[{repo_name}] Created Pull Request #{pr_number} successfully: {pr_url}")

        # 8. Request review and tag author of last commit
        author_username = None
        if last_commit_sha:
            try:
                commit_url = f"https://api.github.com/repos/{repo_name}/commits/{last_commit_sha}"
                commit_res = get_github_session().get(
                    commit_url,
                    headers=headers,
                    timeout=HTTP_TIMEOUT_SECONDS,
                )
                if commit_res.status_code == 200:
                    commit_data = commit_res.json()
                    author_username = (commit_data.get("author") or {}).get("login")
            except Exception as e:
                logger.warning(f"[{repo_name}] Failed to resolve commit author login: {str(e)}")

        if not author_username:
            author_username = (repo.get("owner") or {}).get("login")
            logger.info(f"[{repo_name}] Falling back to repo owner username: {author_username}")

        if author_username:
            if pr_author and author_username.lower() == pr_author.lower():
                logger.info(
                    f"[{repo_name}] Skipping reviewer assignment for {author_username} "
                    f"(same user as PR author)."
                )
            else:
                reviewers_url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}/requested_reviewers"
                rev_res = github_post_with_connect_retry(
                    reviewers_url,
                    headers=headers,
                    json={"reviewers": [author_username]},
                    timeout=HTTP_TIMEOUT_SECONDS,
                )
                if rev_res.status_code == 201:
                    logger.info(f"[{repo_name}] Assigned reviewer: {author_username}")
                else:
                    logger.warning(
                        f"[{repo_name}] Failed to assign reviewer {author_username}: "
                        f"{rev_res.status_code} - {rev_res.text}"
                    )

            comments_url = f"https://api.github.com/repos/{repo_name}/issues/{pr_number}/comments"
            comment_res = github_post_with_connect_retry(
                comments_url,
                headers=headers,
                json={
                    "body": f"Hey @{author_username}, please review this automated security remediation pull request."
                },
                timeout=HTTP_TIMEOUT_SECONDS,
            )
            if comment_res.status_code == 201:
                logger.info(f"[{repo_name}] Tagged author in comment.")
            else:
                logger.warning(
                    f"[{repo_name}] Failed to add comment: {comment_res.status_code} - {comment_res.text}"
                )

        return {"action": "pr_created", "pr_url": pr_url, "pr_number": pr_number}

    except subprocess.CalledProcessError as e:
        logger.error(f"[{repo_name}] Command failure during auto-remediation/push: {str(e)}")
    except Exception as e:
        logger.error(f"[{repo_name}] Unexpected error during remediation and PR creation: {str(e)}")
