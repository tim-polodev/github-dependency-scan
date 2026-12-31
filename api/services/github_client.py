"""
api.services.github_client — Self-contained GitHub REST client for the API server.

Handles repository discovery, open remediation PR checks, and AGENTS.md read/push
without importing the scanner package (Dockerfile.api copies only api/).
"""
import base64
import datetime
import logging
import re
from typing import Any, Dict, List, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from api.config import settings

logger = logging.getLogger(__name__)

_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_AUTO_REMEDIATION_PREFIXES = (
    "dependency-check/auto-remediations-",
    "dependency-check/ai-remediation-",
)

_session: Optional[requests.Session] = None


def _get_session() -> requests.Session:
    global _session
    if _session is None:
        retry = Retry(
            total=3,
            connect=3,
            read=2,
            status=3,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET", "HEAD", "OPTIONS"}),
        )
        adapter = HTTPAdapter(max_retries=retry)
        session = requests.Session()
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        _session = session
    return _session


def validate_repo_segment(segment: str) -> str:
    """Validate a GitHub owner or repo path segment to prevent traversal/injection."""
    val = (segment or "").strip()
    if not val or val in (".", "..") or not _REPO_SEGMENT_RE.match(val):
        raise ValueError(f"Invalid GitHub repository segment: '{segment}'")
    return val


def validate_repo_name(owner: str, repo: str) -> str:
    """Validate and combine owner/repo."""
    return f"{validate_repo_segment(owner)}/{validate_repo_segment(repo)}"


def get_github_headers() -> Dict[str, str]:
    """Build standard GitHub API headers using the configured token."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if settings.GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {settings.GITHUB_TOKEN}"
    return headers


def get_github_config_summary() -> Dict[str, Any]:
    """Return non-sensitive GitHub discovery configuration summary."""
    return {
        "has_token": bool(settings.GITHUB_TOKEN),
        "github_user": settings.GITHUB_USER or "",
        "github_org": settings.GITHUB_ORG or "",
        "github_repos": settings.GITHUB_REPOS or "",
        "skip_archived_repos": settings.SKIP_ARCHIVED_REPOS,
        "skip_forked_repos": settings.SKIP_FORKED_REPOS,
    }


def _normalize_repo(raw: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "repo_name": raw.get("full_name", ""),
        "clone_url": raw.get("clone_url", ""),
        "html_url": raw.get("html_url", ""),
        "default_branch": raw.get("default_branch", "main"),
        "private": bool(raw.get("private", False)),
        "archived": bool(raw.get("archived", False)),
        "fork": bool(raw.get("fork", False)),
        "language": raw.get("language") or "",
        "owner_login": (raw.get("owner") or {}).get("login", ""),
        "pushed_at": raw.get("pushed_at") or "",
    }


def discover_repositories(
    github_user: Optional[str] = None,
    github_org: Optional[str] = None,
    github_repos: Optional[str] = None,
    skip_archived: Optional[bool] = None,
    skip_forked: Optional[bool] = None,
) -> List[Dict[str, Any]]:
    """Discover repositories from GitHub using active config with optional overrides."""
    if not settings.GITHUB_TOKEN:
        raise RuntimeError(
            "GITHUB_TOKEN is not configured on the API server. "
            "Configure GITHUB_TOKEN before syncing repositories."
        )

    eff_repos = github_repos if github_repos is not None else settings.GITHUB_REPOS
    eff_org = github_org if github_org is not None else settings.GITHUB_ORG
    eff_user = github_user if github_user is not None else settings.GITHUB_USER
    eff_skip_archived = settings.SKIP_ARCHIVED_REPOS if skip_archived is None else skip_archived
    eff_skip_forked = settings.SKIP_FORKED_REPOS if skip_forked is None else skip_forked

    headers = get_github_headers()
    timeout = settings.HTTP_TIMEOUT_SECONDS
    session = _get_session()

    if eff_repos and eff_repos.strip():
        repo_names = [r.strip() for r in eff_repos.split(",") if r.strip()]
        discovered: List[Dict[str, Any]] = []
        for name in repo_names:
            if "/" not in name:
                raise ValueError(f"Repository '{name}' must be in 'owner/repo' format.")
            owner_part, repo_part = name.split("/", 1)
            safe_name = validate_repo_name(owner_part, repo_part)
            res = session.get(
                f"https://api.github.com/repos/{safe_name}",
                headers=headers,
                timeout=timeout,
            )
            if res.status_code == 200:
                discovered.append(_normalize_repo(res.json()))
            else:
                logger.warning(f"Failed to fetch repo {safe_name}: {res.status_code} - {res.text[:300]}")
        return discovered

    if eff_org and eff_org.strip():
        url = f"https://api.github.com/orgs/{validate_repo_segment(eff_org)}/repos"
    elif eff_user and eff_user.strip():
        url = f"https://api.github.com/users/{validate_repo_segment(eff_user)}/repos"
    else:
        url = "https://api.github.com/user/repos"

    raw_repos: List[Dict[str, Any]] = []
    page = 1
    while True:
        res = session.get(
            url,
            headers=headers,
            params={"per_page": 100, "page": page, "type": "all"},
            timeout=timeout,
        )
        if res.status_code != 200:
            raise RuntimeError(f"GitHub API error ({res.status_code}): {res.text[:300]}")
        page_items = res.json()
        if not page_items:
            break
        raw_repos.extend(page_items)
        if len(page_items) < 100:
            break
        page += 1

    filtered: List[Dict[str, Any]] = []
    for raw in raw_repos:
        if eff_skip_archived and raw.get("archived"):
            continue
        if eff_skip_forked and raw.get("fork"):
            continue
        filtered.append(_normalize_repo(raw))
    return filtered


def get_repo_info(repo_name: str) -> Dict[str, Any]:
    """Fetch repository metadata (including default_branch) from GitHub."""
    if not settings.GITHUB_TOKEN:
        raise RuntimeError("GITHUB_TOKEN is not configured on the API server.")
    res = _get_session().get(
        f"https://api.github.com/repos/{repo_name}",
        headers=get_github_headers(),
        timeout=settings.HTTP_TIMEOUT_SECONDS,
    )
    if res.status_code != 200:
        raise RuntimeError(f"Failed to fetch repo '{repo_name}': {res.status_code} - {res.text[:300]}")
    return _normalize_repo(res.json())


def list_open_remediation_prs(repo_name: str, base_branch: Optional[str] = None) -> List[Dict[str, Any]]:
    """List open pull requests created by the dependency-check auto-remediation flows."""
    if not settings.GITHUB_TOKEN:
        raise RuntimeError("GITHUB_TOKEN is not configured on the API server.")

    headers = get_github_headers()
    timeout = settings.HTTP_TIMEOUT_SECONDS
    url = f"https://api.github.com/repos/{repo_name}/pulls"
    params: Dict[str, Any] = {"state": "open", "per_page": 100, "page": 1}
    if base_branch:
        params["base"] = base_branch

    matches: List[Dict[str, Any]] = []
    session = _get_session()
    while True:
        res = session.get(url, headers=headers, params=params, timeout=timeout)
        if res.status_code != 200:
            raise RuntimeError(f"Failed to list open PRs for '{repo_name}': {res.status_code} - {res.text[:300]}")
        page_prs = res.json()
        if not page_prs:
            break
        for pr in page_prs:
            head_ref = (pr.get("head") or {}).get("ref", "")
            if head_ref.startswith(_AUTO_REMEDIATION_PREFIXES):
                matches.append({
                    "number": pr.get("number"),
                    "title": pr.get("title") or "",
                    "html_url": pr.get("html_url") or "",
                    "head_ref": head_ref,
                    "base_ref": (pr.get("base") or {}).get("ref", ""),
                    "created_at": pr.get("created_at") or "",
                    "updated_at": pr.get("updated_at") or "",
                    "user": (pr.get("user") or {}).get("login", ""),
                })
        if len(page_prs) < 100:
            break
        params["page"] += 1
    return matches


def get_agents_md_from_github(repo_name: str, ref: Optional[str] = None) -> Dict[str, Any]:
    """Read AGENTS.md from a GitHub repository via Contents API."""
    if not settings.GITHUB_TOKEN:
        raise RuntimeError("GITHUB_TOKEN is not configured on the API server.")

    params = {"ref": ref} if ref else None
    res = _get_session().get(
        f"https://api.github.com/repos/{repo_name}/contents/AGENTS.md",
        headers=get_github_headers(),
        params=params,
        timeout=settings.HTTP_TIMEOUT_SECONDS,
    )
    if res.status_code == 404:
        return {"exists": False, "content": "", "sha": None, "html_url": ""}
    if res.status_code != 200:
        raise RuntimeError(f"Failed to read AGENTS.md from '{repo_name}': {res.status_code} - {res.text[:300]}")

    data = res.json()
    encoded = data.get("content") or ""
    content = base64.b64decode(encoded).decode("utf-8", errors="replace") if encoded else ""
    return {
        "exists": True,
        "content": content,
        "sha": data.get("sha"),
        "html_url": data.get("html_url") or "",
    }


def push_agents_md_to_github(
    repo_name: str,
    content: str,
    branch: Optional[str] = None,
    commit_message: Optional[str] = None,
    create_pr: bool = False,
) -> Dict[str, Any]:
    """Create or update AGENTS.md on GitHub (either directly on branch or via a PR)."""
    if not settings.GITHUB_TOKEN:
        raise RuntimeError("GITHUB_TOKEN is not configured on the API server.")

    headers = get_github_headers()
    timeout = settings.HTTP_TIMEOUT_SECONDS
    repo_info = get_repo_info(repo_name)
    base_branch = (branch or repo_info.get("default_branch") or "main").strip()
    message = (commit_message or "chore: add/update centralized AGENTS.md").strip()
    target_branch = base_branch

    if create_pr:
        ref_res = _get_session().get(
            f"https://api.github.com/repos/{repo_name}/git/ref/heads/{base_branch}",
            headers=headers,
            timeout=timeout,
        )
        if ref_res.status_code != 200:
            raise RuntimeError(
                f"Failed to resolve base branch '{base_branch}' in '{repo_name}': "
                f"{ref_res.status_code} - {ref_res.text[:300]}"
            )
        base_sha = ((ref_res.json().get("object") or {}).get("sha")) or ""
        if not base_sha:
            raise RuntimeError(f"Base branch '{base_branch}' returned no commit SHA.")

        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
        target_branch = f"dependency-check/agents-md-{ts}"
        create_ref_res = requests.post(
            f"https://api.github.com/repos/{repo_name}/git/refs",
            headers=headers,
            json={"ref": f"refs/heads/{target_branch}", "sha": base_sha},
            timeout=timeout,
        )
        if create_ref_res.status_code not in (200, 201):
            raise RuntimeError(
                f"Failed to create branch '{target_branch}': "
                f"{create_ref_res.status_code} - {create_ref_res.text[:300]}"
            )

    existing = get_agents_md_from_github(repo_name, ref=target_branch)
    payload: Dict[str, Any] = {
        "message": message,
        "content": base64.b64encode((content or "").encode("utf-8")).decode("ascii"),
        "branch": target_branch,
    }
    if existing.get("sha"):
        payload["sha"] = existing["sha"]

    put_res = requests.put(
        f"https://api.github.com/repos/{repo_name}/contents/AGENTS.md",
        headers=headers,
        json=payload,
        timeout=timeout,
    )
    if put_res.status_code not in (200, 201):
        raise RuntimeError(
            f"Failed to commit AGENTS.md to '{repo_name}' ({target_branch}): "
            f"{put_res.status_code} - {put_res.text[:300]}"
        )
    put_data = put_res.json()
    new_sha = (put_data.get("content") or {}).get("sha")
    html_url = (put_data.get("content") or {}).get("html_url") or ""
    commit_url = (put_data.get("commit") or {}).get("html_url") or ""

    pr_url = ""
    pr_number = None
    if create_pr:
        pr_res = requests.post(
            f"https://api.github.com/repos/{repo_name}/pulls",
            headers=headers,
            json={
                "title": message,
                "head": target_branch,
                "base": base_branch,
                "body": (
                    "This PR adds or updates `AGENTS.md` from the centralized "
                    "Dependency-Check AI Dashboard."
                ),
            },
            timeout=timeout,
        )
        if pr_res.status_code != 201:
            raise RuntimeError(
                f"AGENTS.md committed to '{target_branch}', but failed to open PR: "
                f"{pr_res.status_code} - {pr_res.text[:300]}"
            )
        pr_data = pr_res.json()
        pr_url = pr_data.get("html_url") or ""
        pr_number = pr_data.get("number")

    return {
        "repo_name": repo_name,
        "branch": target_branch,
        "base_branch": base_branch,
        "sha": new_sha,
        "html_url": html_url,
        "commit_url": commit_url,
        "pr_url": pr_url,
        "pr_number": pr_number,
        "created_pr": create_pr,
    }
