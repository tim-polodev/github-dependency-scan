"""
api.services.k8s_client — Kubernetes Job runner & pod log reader with local fallback.

Self-contained inside api/ so Dockerfile.api does not require the scanner package.
"""
import copy
import datetime
import hashlib
import importlib.util
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from api.config import settings

logger = logging.getLogger(__name__)

_SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
_SA_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
_SA_NAMESPACE_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
_K8S_API_HOST = "https://kubernetes.default.svc"

_LABEL_APP = "dependency-check"
_LABEL_MANUAL_SCANNER = "manual-scanner"
_LABEL_AI_REMEDIATOR = "ai-remediator"
_LABEL_REPO = "dependency-check/repo"
_ANNOTATION_REPO_NAME = "dependency-check/repo-name"

_NON_RFC1123_RE = re.compile(r"[^a-z0-9-]+")
_SECRET_PATTERNS = [
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{20,})"),
    re.compile(r"(github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"(x-access-token:)[^@\s/]+"),
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE),
    re.compile(r"(sk-[A-Za-z0-9_\-]{20,})"),
    re.compile(r"(mongodb(?:\+srv)?://)[^:@/\s]+:[^@/\s]+@"),
]


def redact_secrets(text: str) -> str:
    """Mask tokens, API keys, and credentials in logs."""
    result = str(text or "")
    token = settings.GITHUB_TOKEN or os.getenv("GITHUB_TOKEN", "")
    if token and len(token) >= 8:
        result = result.replace(token, "***REDACTED***")
    for idx, pattern in enumerate(_SECRET_PATTERNS):
        if idx in (2, 3, 5):
            result = pattern.sub(r"\1***REDACTED***", result)
        else:
            result = pattern.sub("***REDACTED***", result)
    return result


def is_in_cluster() -> bool:
    return os.path.isfile(_SA_TOKEN_PATH)


def resolve_namespace() -> str:
    if settings.K8S_NAMESPACE:
        return settings.K8S_NAMESPACE
    if os.path.isfile(_SA_NAMESPACE_PATH):
        try:
            ns = open(_SA_NAMESPACE_PATH, "r").read().strip()
            if ns:
                return ns
        except OSError:
            pass
    return "dependency-check"


def resolve_execution_mode() -> str:
    mode = (settings.SCAN_EXECUTION_MODE or "auto").lower()
    if mode in ("k8s", "local"):
        return mode
    return "k8s" if is_in_cluster() else "local"


def sanitize_repo_label(repo_name: str) -> str:
    """Convert owner/repo into the exact RFC 1123 label used by scanner/k8s_jobs.py."""
    slug = _NON_RFC1123_RE.sub("-", (repo_name or "repo").lower()).strip("-") or "repo"
    digest = hashlib.sha256((repo_name or "repo").encode("utf-8")).hexdigest()[:8]
    max_slug = 63 - len(digest) - 1
    return f"{slug[:max_slug].rstrip('-')}-{digest}"


def sanitize_manual_job_name(prefix: str, repo_name: str, timestamp: Optional[str] = None) -> str:
    """Build an RFC 1123 compliant Job name (<= 63 chars)."""
    if timestamp is None:
        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    safe_prefix = _NON_RFC1123_RE.sub("-", (prefix or "scan").lower()).strip("-") or "scan"
    ts_part = f"-{timestamp}"
    slug = _NON_RFC1123_RE.sub("-", (repo_name or "repo").lower()).strip("-") or "repo"
    digest = hashlib.sha256((repo_name or "repo").encode("utf-8")).hexdigest()[:6]
    max_slug = 63 - len(safe_prefix) - 1 - len(digest) - 1 - len(ts_part)
    slug = slug[:max(1, max_slug)].rstrip("-") or "r"
    return f"{safe_prefix}-{slug}-{digest}{ts_part}"


def _in_cluster_auth() -> Tuple[Dict[str, str], Any]:
    if not os.path.isfile(_SA_TOKEN_PATH):
        raise RuntimeError("In-cluster ServiceAccount token not found.")
    token = open(_SA_TOKEN_PATH, "r").read().strip()
    verify = _SA_CA_PATH if os.path.isfile(_SA_CA_PATH) else True
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, verify


def read_opencode_models() -> List[str]:
    """Read available <provider>/<model> identifiers from mounted opencode.json if present."""
    path = settings.OPENCODE_CONFIG_PATH
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, "r") as f:
            data = json.load(f)
        providers = data.get("provider") or {}
        models: List[str] = []
        for provider_id, cfg in providers.items():
            if not isinstance(cfg, dict):
                continue
            for model_id in (cfg.get("models") or {}).keys():
                models.append(f"{provider_id}/{model_id}")
        return sorted(set(models))
    except Exception as e:
        logger.warning(f"Failed to read OpenCode config from '{path}': {e}")
        return []


def _upsert_env(env_list: List[Dict[str, Any]], name: str, value: str) -> None:
    for item in env_list:
        if item.get("name") == name:
            item.pop("valueFrom", None)
            item["value"] = value
            return
    env_list.append({"name": name, "value": value})


def _build_minimal_scanner_job_spec(image: str) -> Dict[str, Any]:
    return {
        "activeDeadlineSeconds": 3600,
        "backoffLimit": 0,
        "ttlSecondsAfterFinished": 86400,
        "template": {
            "metadata": {"labels": {"app.kubernetes.io/name": _LABEL_APP}},
            "spec": {
                "serviceAccountName": "dependency-scanner",
                "restartPolicy": "Never",
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 1000,
                    "runAsGroup": 1000,
                    "fsGroup": 1000,
                },
                "containers": [
                    {
                        "name": "scanner",
                        "image": image,
                        "imagePullPolicy": "IfNotPresent",
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "env": [
                            {
                                "name": "GITHUB_TOKEN",
                                "valueFrom": {
                                    "secretKeyRef": {
                                        "name": "dependency-check-secrets",
                                        "key": "GITHUB_TOKEN",
                                    }
                                },
                            },
                            {
                                "name": "MONGO_URI",
                                "valueFrom": {
                                    "secretKeyRef": {
                                        "name": "dependency-check-secrets",
                                        "key": "MONGO_URI",
                                        "optional": True,
                                    }
                                },
                            },
                            {"name": "DATA_DIR", "value": "/data"},
                            {"name": "TRIVY_CACHE_DIR", "value": "/data/trivy-cache"},
                        ],
                    }
                ],
            },
        },
    }


def _trigger_k8s_manual_scan(
    repo_name: str,
    job_name: str,
    force_new_pr: bool,
    run_remediation: bool,
    trigger_mode: str,
) -> Dict[str, Any]:
    ns = resolve_namespace()
    headers, verify = _in_cluster_auth()
    cronjob_url = f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/cronjobs/{settings.SCANNER_CRONJOB_NAME}"
    res = requests.get(cronjob_url, headers=headers, verify=verify, timeout=settings.HTTP_TIMEOUT_SECONDS)

    if res.status_code == 200:
        cj = res.json()
        job_spec = copy.deepcopy(((cj.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {})
    elif res.status_code == 404 and settings.SCANNER_JOB_IMAGE:
        job_spec = _build_minimal_scanner_job_spec(settings.SCANNER_JOB_IMAGE)
    else:
        raise RuntimeError(
            f"Failed to load CronJob '{settings.SCANNER_CRONJOB_NAME}' in namespace '{ns}': "
            f"{res.status_code} - {res.text[:300]}"
        )

    job_spec["backoffLimit"] = 0
    job_spec["ttlSecondsAfterFinished"] = 86400
    tmpl = job_spec.setdefault("template", {})
    tmpl_meta = tmpl.setdefault("metadata", {})
    tmpl_labels = tmpl_meta.setdefault("labels", {})
    repo_label = sanitize_repo_label(repo_name)
    tmpl_labels.update({
        "app.kubernetes.io/name": _LABEL_APP,
        "app.kubernetes.io/component": _LABEL_MANUAL_SCANNER,
        _LABEL_REPO: repo_label,
    })

    pod_spec = tmpl.setdefault("spec", {})
    pod_spec["restartPolicy"] = "Never"
    containers = pod_spec.get("containers") or []
    scanner_container = next((c for c in containers if c.get("name") == "scanner"), None)
    if scanner_container is None and containers:
        scanner_container = containers[0]
    if scanner_container is None:
        raise RuntimeError("CronJob template contains no scanner container.")

    env_list = scanner_container.setdefault("env", [])
    _upsert_env(env_list, "GITHUB_REPOS", repo_name)
    _upsert_env(env_list, "FORCE_NEW_PR", "true" if force_new_pr else "false")
    _upsert_env(env_list, "SKIP_REMEDIATION", "false" if run_remediation else "true")
    _upsert_env(env_list, "SCAN_TRIGGER_MODE", trigger_mode)
    _upsert_env(env_list, "SCAN_JOB_NAME", job_name)

    manifest = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name,
            "namespace": ns,
            "labels": {
                "app.kubernetes.io/name": _LABEL_APP,
                "app.kubernetes.io/component": _LABEL_MANUAL_SCANNER,
                _LABEL_REPO: repo_label,
            },
            "annotations": {
                _ANNOTATION_REPO_NAME: repo_name,
                "dependency-check/trigger-mode": trigger_mode,
            },
        },
        "spec": job_spec,
    }

    jobs_url = f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs"
    create_res = requests.post(
        jobs_url,
        headers=headers,
        json=manifest,
        verify=verify,
        timeout=settings.HTTP_TIMEOUT_SECONDS,
    )
    if create_res.status_code not in (200, 201):
        raise RuntimeError(
            f"Failed to create manual scanner Job '{job_name}': "
            f"{create_res.status_code} - {create_res.text[:300]}"
        )
    return {"job_name": job_name, "execution_mode": "k8s", "namespace": ns}


def _trigger_local_manual_scan(
    repo_name: str,
    job_name: str,
    force_new_pr: bool,
    run_remediation: bool,
    trigger_mode: str,
    on_local_complete: Optional[Callable[[str, str, str], None]] = None,
) -> Dict[str, Any]:
    if importlib.util.find_spec("scanner") is None:
        raise RuntimeError(
            "Local scan execution unavailable: 'scanner' package is not importable in this runtime. "
            "Run in Kubernetes mode (SCAN_EXECUTION_MODE=k8s) or start the API from the repository root."
        )
    if not shutil.which("trivy"):
        raise RuntimeError(
            "Local scan execution unavailable: 'trivy' binary was not found on PATH."
        )

    env = dict(os.environ)
    env.update({
        "GITHUB_REPOS": repo_name,
        "FORCE_NEW_PR": "true" if force_new_pr else "false",
        "SKIP_REMEDIATION": "false" if run_remediation else "true",
        "SCAN_TRIGGER_MODE": trigger_mode,
        "SCAN_JOB_NAME": job_name,
        "MONGO_URI": settings.MONGODB_URI,
        "MONGO_DB": settings.MONGODB_DB_NAME,
    })
    if settings.GITHUB_TOKEN:
        env["GITHUB_TOKEN"] = settings.GITHUB_TOKEN

    proc = subprocess.Popen(
        [sys.executable, "-m", "scanner"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    def _wait_and_report():
        try:
            _out, err = proc.communicate()
            if on_local_complete:
                if proc.returncode == 0:
                    on_local_complete(job_name, "SUCCEEDED", "")
                else:
                    on_local_complete(job_name, "FAILED", redact_secrets((err or "")[-1000:]))
        except Exception as e:
            if on_local_complete:
                on_local_complete(job_name, "FAILED", redact_secrets(str(e)))

    thread = threading.Thread(target=_wait_and_report, daemon=True)
    thread.start()
    return {"job_name": job_name, "execution_mode": "local", "namespace": ""}


def trigger_manual_scan_job(
    repo_name: str,
    force_new_pr: bool = False,
    run_remediation: bool = True,
    on_local_complete: Optional[Callable[[str, str, str], None]] = None,
) -> Dict[str, Any]:
    """Launch a single-repo scan (and optional 2-tier remediation) in K8s or local fallback."""
    trigger_mode = "manual_pr" if force_new_pr else "manual_scan"
    prefix = "manual-pr" if force_new_pr else "manual-scan"
    job_name = sanitize_manual_job_name(prefix, repo_name)
    mode = resolve_execution_mode()

    if mode == "k8s":
        return _trigger_k8s_manual_scan(
            repo_name=repo_name,
            job_name=job_name,
            force_new_pr=force_new_pr,
            run_remediation=run_remediation,
            trigger_mode=trigger_mode,
        )
    return _trigger_local_manual_scan(
        repo_name=repo_name,
        job_name=job_name,
        force_new_pr=force_new_pr,
        run_remediation=run_remediation,
        trigger_mode=trigger_mode,
        on_local_complete=on_local_complete,
    )


def _derive_job_status(job: Dict[str, Any]) -> str:
    status = job.get("status") or {}
    for cond in status.get("conditions") or []:
        if cond.get("type") == "Complete" and cond.get("status") == "True":
            return "SUCCEEDED"
        if cond.get("type") == "Failed" and cond.get("status") == "True":
            return "FAILED"
    if (status.get("active") or 0) > 0:
        return "RUNNING"
    if (status.get("succeeded") or 0) > 0:
        return "SUCCEEDED"
    if (status.get("failed") or 0) > 0:
        return "FAILED"
    return "PENDING"


def get_job_status(job_name: str, namespace: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Inspect a Kubernetes Job and its Pod container states."""
    if not is_in_cluster() or not job_name:
        return None
    ns = namespace or resolve_namespace()
    headers, verify = _in_cluster_auth()
    try:
        res = requests.get(
            f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs/{job_name}",
            headers=headers,
            verify=verify,
            timeout=settings.HTTP_TIMEOUT_SECONDS,
        )
        if res.status_code != 200:
            return None
        job = res.json()
        pod_phase = ""
        containers: Dict[str, str] = {}
        pods_res = requests.get(
            f"{_K8S_API_HOST}/api/v1/namespaces/{ns}/pods",
            headers=headers,
            params={"labelSelector": f"job-name={job_name}"},
            verify=verify,
            timeout=settings.HTTP_TIMEOUT_SECONDS,
        )
        if pods_res.status_code == 200:
            items = (pods_res.json() or {}).get("items") or []
            if items:
                p_status = items[0].get("status") or {}
                pod_phase = p_status.get("phase") or ""
                for cs in list(p_status.get("initContainerStatuses") or []) + list(
                    p_status.get("containerStatuses") or []
                ):
                    state = cs.get("state") or {}
                    c_name = cs.get("name") or ""
                    if "running" in state:
                        containers[c_name] = "RUNNING"
                    elif "terminated" in state:
                        exit_code = state["terminated"].get("exitCode")
                        containers[c_name] = "SUCCEEDED" if exit_code == 0 else "FAILED"
                    elif "waiting" in state:
                        containers[c_name] = state["waiting"].get("reason") or "WAITING"

        return {
            "job_name": job_name,
            "status": _derive_job_status(job),
            "pod_phase": pod_phase,
            "containers": containers,
            "start_time": (job.get("status") or {}).get("startTime") or "",
            "completion_time": (job.get("status") or {}).get("completionTime") or "",
        }
    except Exception as e:
        logger.warning(f"Failed to query K8s job '{job_name}': {e}")
        return None


def get_job_container_logs(
    job_name: str,
    container_name: str,
    namespace: Optional[str] = None,
    tail_lines: int = 500,
) -> Optional[str]:
    """Read logs from a specific container inside a Kubernetes Job's pod."""
    if not is_in_cluster() or not job_name or not container_name:
        return None
    ns = namespace or resolve_namespace()
    headers, verify = _in_cluster_auth()
    try:
        pods_res = requests.get(
            f"{_K8S_API_HOST}/api/v1/namespaces/{ns}/pods",
            headers=headers,
            params={"labelSelector": f"job-name={job_name}"},
            verify=verify,
            timeout=settings.HTTP_TIMEOUT_SECONDS,
        )
        if pods_res.status_code != 200:
            return None
        items = (pods_res.json() or {}).get("items") or []
        if not items:
            return None
        pod_name = (items[0].get("metadata") or {}).get("name")
        if not pod_name:
            return None
        log_res = requests.get(
            f"{_K8S_API_HOST}/api/v1/namespaces/{ns}/pods/{pod_name}/log",
            headers=headers,
            params={"container": container_name, "tailLines": tail_lines},
            verify=verify,
            timeout=settings.HTTP_TIMEOUT_SECONDS,
        )
        if log_res.status_code == 200:
            return redact_secrets(log_res.text)
        return None
    except Exception as e:
        logger.warning(f"Failed to read container logs for {job_name}/{container_name}: {e}")
        return None


def find_latest_k8s_jobs_for_repo(repo_name: str, namespace: Optional[str] = None) -> Dict[str, Optional[Dict[str, Any]]]:
    """Return latest manual-scanner and ai-remediator K8s Jobs for repo_name."""
    result: Dict[str, Optional[Dict[str, Any]]] = {"manual_scanner": None, "ai_remediator": None}
    if not is_in_cluster():
        return result

    ns = namespace or resolve_namespace()
    headers, verify = _in_cluster_auth()
    repo_label = sanitize_repo_label(repo_name)
    try:
        res = requests.get(
            f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs",
            headers=headers,
            params={"labelSelector": f"{_LABEL_REPO}={repo_label}"},
            verify=verify,
            timeout=settings.HTTP_TIMEOUT_SECONDS,
        )
        if res.status_code != 200:
            return result
        items = (res.json() or {}).get("items") or []
        items.sort(
            key=lambda j: str((j.get("metadata") or {}).get("creationTimestamp") or ""),
            reverse=True,
        )
        for job in items:
            meta = job.get("metadata") or {}
            comp = (meta.get("labels") or {}).get("app.kubernetes.io/component")
            summary = {
                "job_name": meta.get("name") or "",
                "status": _derive_job_status(job),
                "creation_timestamp": meta.get("creationTimestamp") or "",
            }
            if comp == _LABEL_MANUAL_SCANNER and result["manual_scanner"] is None:
                result["manual_scanner"] = summary
            elif comp == _LABEL_AI_REMEDIATOR and result["ai_remediator"] is None:
                result["ai_remediator"] = summary
    except Exception as e:
        logger.warning(f"Failed to list K8s jobs for '{repo_name}': {e}")
    return result


def list_dependency_check_jobs(namespace: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Fetch all dependency-check K8s Jobs in one call and index by name and repo."""
    empty: Dict[str, Dict[str, Any]] = {
        "by_name": {},
        "latest_ai_by_repo": {},
        "latest_manual_by_repo": {},
    }
    if not is_in_cluster():
        return empty

    ns = namespace or resolve_namespace()
    headers, verify = _in_cluster_auth()
    try:
        res = requests.get(
            f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs",
            headers=headers,
            params={"labelSelector": f"app.kubernetes.io/name={_LABEL_APP}"},
            verify=verify,
            timeout=settings.HTTP_TIMEOUT_SECONDS,
        )
        if res.status_code != 200:
            logger.warning(f"Failed to list dependency-check Jobs: {res.status_code} - {res.text[:200]}")
            return empty

        items = (res.json() or {}).get("items") or []
        items.sort(
            key=lambda j: str((j.get("metadata") or {}).get("creationTimestamp") or ""),
            reverse=True,
        )
        by_name: Dict[str, Dict[str, Any]] = {}
        latest_ai_by_repo: Dict[str, Dict[str, Any]] = {}
        latest_manual_by_repo: Dict[str, Dict[str, Any]] = {}

        for job in items:
            meta = job.get("metadata") or {}
            labels = meta.get("labels") or {}
            annotations = meta.get("annotations") or {}
            status_obj = job.get("status") or {}
            job_name = meta.get("name") or ""
            if not job_name:
                continue
            comp = labels.get("app.kubernetes.io/component") or ""
            repo_name = annotations.get(_ANNOTATION_REPO_NAME) or ""
            derived = _derive_job_status(job)
            summary = {
                "job_name": job_name,
                "component": comp,
                "repo_name": repo_name,
                "repo_label": labels.get(_LABEL_REPO) or "",
                "status": derived,
                "creation_timestamp": meta.get("creationTimestamp") or "",
                "start_time": status_obj.get("startTime") or "",
                "completion_time": status_obj.get("completionTime") or "",
            }
            by_name[job_name] = summary
            if repo_name:
                if comp == _LABEL_AI_REMEDIATOR and repo_name not in latest_ai_by_repo:
                    latest_ai_by_repo[repo_name] = {
                        "job_name": job_name,
                        "status": derived,
                        "creation_timestamp": summary["creation_timestamp"],
                    }
                elif comp == _LABEL_MANUAL_SCANNER and repo_name not in latest_manual_by_repo:
                    latest_manual_by_repo[repo_name] = {
                        "job_name": job_name,
                        "status": derived,
                        "creation_timestamp": summary["creation_timestamp"],
                    }

        return {
            "by_name": by_name,
            "latest_ai_by_repo": latest_ai_by_repo,
            "latest_manual_by_repo": latest_manual_by_repo,
        }
    except Exception as e:
        logger.warning(f"Failed to list dependency-check Jobs: {e}")
        return empty
