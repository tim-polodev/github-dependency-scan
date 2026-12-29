"""
scanner.remediation — Auto-remediation via pip-audit / npm audit fix and GitHub PR creation.
"""
import os
import re
import fnmatch
import datetime
import subprocess

import requests

from scanner.config import (
    FIX_BREAKING_CHANGES,
    CMD_TIMEOUT_SECONDS,
    HTTP_TIMEOUT_SECONDS,
)
from scanner.github import find_open_auto_remediation_pr, get_github_headers
from scanner.logging_setup import logger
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


# ── Main remediation entry point ──────────────────────────────────────────────

def remediate_and_create_pr(repo, temp_dir, report):
    """Run auto-remediation inside temp_dir and create a Pull Request if changes are made."""
    repo_name = repo['full_name']
    default_branch = repo.get('default_branch', 'main')

    # 1. Check for an existing open auto-remediation PR BEFORE doing expensive work
    existing_pr = find_open_auto_remediation_pr(repo_name, default_branch)
    if existing_pr:
        logger.info(
            f"[{repo_name}] An auto-remediation PR (#{existing_pr['number']}, "
            f"{existing_pr['html_url']}) is still open/not merged. "
            f"Skipping remediation and duplicate PR creation."
        )
        return

    # 2. Run ecosystem-specific remediation tools
    req_file = os.path.join(temp_dir, "requirements.txt")
    if os.path.exists(req_file):
        logger.info(f"[{repo_name}] Running pre-installed pip-audit --fix...")
        try:
            run_cmd(
                ["pip-audit", "-r", "requirements.txt", "--fix"],
                cwd=temp_dir,
                check=False,
                timeout=CMD_TIMEOUT_SECONDS,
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
        npm_cmd = ["npm", "audit", "fix"]
        if FIX_BREAKING_CHANGES:
            logger.info(f"[{repo_name}] Found package.json. Running npm audit fix --force...")
            npm_cmd.append("--force")
        else:
            logger.info(f"[{repo_name}] Found package.json. Running npm audit fix...")
        try:
            run_cmd(npm_cmd, cwd=temp_dir, check=False, timeout=CMD_TIMEOUT_SECONDS)
        except Exception as e:
            logger.error(f"[{repo_name}] Failed to run npm audit fix: {str(e)}")

    # 3. Check if allowed dependency/lock files changed
    try:
        status_res = run_cmd(
            ["git", "status", "--porcelain"],
            cwd=temp_dir,
            timeout=_GIT_TIMEOUT_SECONDS,
        )
        changed_files = filter_remediation_files(status_res.stdout)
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

        # 4. Create branch and stage ONLY allowed dependency files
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

        # 5. Push to remote
        logger.info(f"[{repo_name}] Pushing branch {branch_name} to remote...")
        run_cmd(["git", "push", "origin", branch_name], cwd=temp_dir, timeout=_GIT_TIMEOUT_SECONDS)

        # 6. Create Pull Request via GitHub API
        headers = get_github_headers()

        findings_list = []
        for finding in report.get("findings", []):
            if finding.get("severity") in ["HIGH", "CRITICAL"]:
                findings_list.append(
                    f"- **{finding.get('cve')}** ({finding.get('severity')}): "
                    f"`{finding.get('dependency')}` - {finding.get('description')}"
                )
        findings_body = "\n".join(findings_list)

        npm_fix_cmd = "npm audit fix --force" if FIX_BREAKING_CHANGES else "npm audit fix"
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
        pr_res = requests.post(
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
        logger.info(f"[{repo_name}] Created Pull Request #{pr_number} successfully: {pr_url}")

        # 7. Request review and tag author of last commit
        author_username = None
        if last_commit_sha:
            try:
                commit_url = f"https://api.github.com/repos/{repo_name}/commits/{last_commit_sha}"
                commit_res = requests.get(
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
            reviewers_url = f"https://api.github.com/repos/{repo_name}/pulls/{pr_number}/requested_reviewers"
            rev_res = requests.post(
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
            comment_res = requests.post(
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

    except subprocess.CalledProcessError as e:
        logger.error(f"[{repo_name}] Command failure during auto-remediation/push: {str(e)}")
    except Exception as e:
        logger.error(f"[{repo_name}] Unexpected error during remediation and PR creation: {str(e)}")
