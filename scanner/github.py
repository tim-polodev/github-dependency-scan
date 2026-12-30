"""
scanner.github — GitHub API integration: repository discovery, clone URL generation, and PR lookups.
"""
import base64
import os
import time

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from scanner.config import (
    GITHUB_TOKEN,
    GITHUB_USER,
    GITHUB_ORG,
    GITHUB_REPOS,
    SKIP_ARCHIVED_REPOS,
    SKIP_FORKED_REPOS,
    HTTP_TIMEOUT_SECONDS,
)
from scanner.logging_setup import logger

_AUTO_REMEDIATION_PREFIXES = (
    "dependency-check/auto-remediations-",
    "dependency-check/ai-remediation-",
)

_github_session = None


def create_github_session():
    """Create a requests.Session configured with retries for transient GitHub errors."""
    retry = Retry(
        total=3,
        connect=3,
        read=2,
        status=3,
        backoff_factor=1.0,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET", "HEAD", "OPTIONS"}),
    )
    adapter = HTTPAdapter(max_retries=retry)
    session = requests.Session()
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def get_github_session():
    """Return a lazily initialized shared GitHub HTTP session with retries."""
    global _github_session
    if _github_session is None:
        _github_session = create_github_session()
    return _github_session


def github_post_with_connect_retry(url, headers=None, json=None, timeout=None, retries=2):
    """POST to GitHub retrying ONLY on connect errors (never on ReadTimeout or HTTP errors)."""
    effective_timeout = HTTP_TIMEOUT_SECONDS if timeout is None else timeout
    for attempt in range(retries + 1):
        try:
            return requests.post(
                url,
                headers=headers,
                json=json,
                timeout=effective_timeout,
            )
        except (requests.exceptions.ConnectTimeout, requests.exceptions.ConnectionError) as e:
            if attempt >= retries:
                raise
            logger.warning(
                f"GitHub POST connect error ({attempt + 1}/{retries}) for {url}: {str(e)}; retrying..."
            )
            time.sleep(attempt + 1)


def get_github_headers():
    """Return the standard GitHub API request headers using the active token."""
    token = os.getenv("GITHUB_TOKEN") or GITHUB_TOKEN
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def find_open_auto_remediation_pr(repo_name, base_branch):
    """Return the first open pull request targeting base_branch whose head branch
    was created by the auto-remediation flow, or None if none exists."""
    headers = get_github_headers()
    url = f"https://api.github.com/repos/{repo_name}/pulls"
    params = {"state": "open", "base": base_branch, "per_page": 100, "page": 1}

    while True:
        try:
            res = get_github_session().get(
                url,
                headers=headers,
                params=params,
                timeout=HTTP_TIMEOUT_SECONDS,
            )
        except Exception as e:
            logger.warning(f"[{repo_name}] Failed to query open PRs: {str(e)}")
            return None
        if res.status_code != 200:
            logger.warning(
                f"[{repo_name}] Failed to list open PRs: {res.status_code} - {res.text}"
            )
            return None

        page_prs = res.json()
        if not page_prs:
            break

        for pr in page_prs:
            head_ref = (pr.get("head") or {}).get("ref", "")
            if head_ref.startswith(_AUTO_REMEDIATION_PREFIXES):
                return pr

        params["page"] += 1

    return None


def fetch_repositories():
    """Fetch repositories from GitHub based on configuration."""
    headers = get_github_headers()

    if GITHUB_REPOS:
        repos_list = [r.strip() for r in GITHUB_REPOS.split(",") if r.strip()]
        logger.info(f"Scanning specified repositories: {repos_list}")
        repos = []
        for repo_name in repos_list:
            url = f"https://api.github.com/repos/{repo_name}"
            res = get_github_session().get(url, headers=headers, timeout=HTTP_TIMEOUT_SECONDS)
            if res.status_code == 200:
                repos.append(res.json())
            else:
                logger.error(f"Failed to fetch repository {repo_name}: {res.status_code} - {res.text}")
        return repos

    repos = []
    if GITHUB_ORG:
        url = f"https://api.github.com/orgs/{GITHUB_ORG}/repos"
        logger.info(f"Fetching all repositories for organization: {GITHUB_ORG}")
    elif GITHUB_USER:
        url = f"https://api.github.com/users/{GITHUB_USER}/repos"
        logger.info(f"Fetching all public repositories for user: {GITHUB_USER}")
    else:
        url = "https://api.github.com/user/repos"
        logger.info("Fetching all accessible repositories for authenticated user")

    params = {"per_page": 100, "page": 1, "type": "all"}
    while True:
        res = get_github_session().get(url, headers=headers, params=params, timeout=HTTP_TIMEOUT_SECONDS)
        if res.status_code != 200:
            logger.error(f"GitHub API Error: {res.status_code} - {res.text}")
            raise Exception("Failed to list GitHub repositories")

        page_repos = res.json()
        if not page_repos:
            break
        repos.extend(page_repos)
        params["page"] += 1

    filtered = []
    skipped_archived = 0
    skipped_forked = 0
    for repo in repos:
        if SKIP_ARCHIVED_REPOS and repo.get("archived"):
            skipped_archived += 1
            continue
        if SKIP_FORKED_REPOS and repo.get("fork"):
            skipped_forked += 1
            continue
        filtered.append(repo)

    if skipped_archived or skipped_forked:
        logger.info(
            f"Skipped {skipped_archived} archived and {skipped_forked} forked repositories."
        )
    logger.info(f"Discovered {len(filtered)} repositories to process")
    return filtered


def get_git_auth_env(base_env=None):
    """Return a copy of env passing GITHUB_TOKEN via GIT_CONFIG_* http.extraHeader."""
    env = dict(os.environ if base_env is None else base_env)
    env["GIT_TERMINAL_PROMPT"] = "0"
    token = os.getenv("GITHUB_TOKEN") or GITHUB_TOKEN
    if token:
        b64_cred = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
        try:
            idx = int(env.get("GIT_CONFIG_COUNT", "0"))
        except ValueError:
            idx = 0
        env[f"GIT_CONFIG_KEY_{idx}"] = "http.https://github.com/.extraheader"
        env[f"GIT_CONFIG_VALUE_{idx}"] = f"AUTHORIZATION: basic {b64_cred}"
        env["GIT_CONFIG_COUNT"] = str(idx + 1)
    return env


def get_auth_clone_url(repo):
    """Generate authenticated URL for cloning private repositories."""
    raw_url = repo['clone_url']
    token = os.getenv("GITHUB_TOKEN") or GITHUB_TOKEN
    if token and raw_url.startswith("https://github.com/"):
        return raw_url.replace("https://github.com/", f"https://x-access-token:{token}@github.com/")
    return raw_url
