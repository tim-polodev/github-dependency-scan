"""
scanner.k8s_jobs — Spawn isolated, split-privilege Kubernetes Jobs for AI auto-remediation.

Uses the Kubernetes batch/v1 REST API directly via `requests` and the Pod's
in-cluster ServiceAccount token (no external Kubernetes Python SDK required).
"""
import base64
import datetime
import gzip
import hashlib
import json
import os
import re

import boto3
import requests

from scanner import config
from scanner.logging_setup import logger
from scanner.storage import has_ai_remediation_record, save_ai_remediation_record

_SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
_SA_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
_SA_NAMESPACE_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
_K8S_API_HOST = "https://kubernetes.default.svc"

_LABEL_APP = "dependency-check"
_LABEL_COMPONENT = "ai-remediator"
_LABEL_REPO = "dependency-check/repo"
_ANNOTATION_REPO_NAME = "dependency-check/repo-name"
_ANNOTATION_OOM_REPORTED = "dependency-check/oom-reported"

_NON_RFC1123_RE = re.compile(r"[^a-z0-9-]+")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def resolve_namespace():
    """Return configured namespace, in-cluster SA namespace, or default."""
    if config.AI_JOB_NAMESPACE:
        return config.AI_JOB_NAMESPACE
    if os.path.isfile(_SA_NAMESPACE_PATH):
        try:
            ns = open(_SA_NAMESPACE_PATH, "r").read().strip()
            if ns:
                return ns
        except OSError:
            pass
    return "dependency-check"


def sanitize_repo_label(repo_name):
    """Convert owner/repo into a deterministic RFC 1123 label value (<= 63 chars)."""
    slug = _NON_RFC1123_RE.sub("-", (repo_name or "repo").lower()).strip("-") or "repo"
    digest = hashlib.sha256((repo_name or "repo").encode("utf-8")).hexdigest()[:8]
    max_slug = 63 - len(digest) - 1
    return f"{slug[:max_slug].rstrip('-')}-{digest}"


def sanitize_job_name(repo_name, timestamp=None):
    """Build an RFC 1123 compliant Kubernetes Job name (<= 63 chars)."""
    if timestamp is None:
        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    prefix = "ai-fix-"
    ts_part = f"-{timestamp}"
    slug = _NON_RFC1123_RE.sub("-", (repo_name or "repo").lower()).strip("-") or "repo"
    digest = hashlib.sha256((repo_name or "repo").encode("utf-8")).hexdigest()[:6]
    max_slug = 63 - len(prefix) - len(digest) - 1 - len(ts_part)
    slug = slug[:max_slug].rstrip("-") or "r"
    return f"{prefix}{slug}-{digest}{ts_part}"


def _sanitize_text(text, max_len=400):
    """Strip control characters and truncate untrusted advisory text."""
    cleaned = _CTRL_CHARS_RE.sub(" ", str(text or "")).strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


_MEMORY_QTY_RE = re.compile(r"^([0-9]+)(Ki|Mi|Gi|M|G)$")


def _parse_k8s_memory_bytes(qty):
    """Parse a simple Kubernetes memory quantity string to bytes, or None."""
    if not qty:
        return None
    match = _MEMORY_QTY_RE.match(str(qty).strip())
    if not match:
        return None
    num = int(match.group(1))
    unit = match.group(2)
    mult = {
        "Ki": 1024,
        "Mi": 1024 ** 2,
        "Gi": 1024 ** 3,
        "M": 1000 ** 2,
        "G": 1000 ** 3,
    }[unit]
    return num * mult


def resolve_ai_job_settings(repo_settings=None):
    """Merge global config defaults with non-empty per-repo overrides."""
    s = repo_settings if isinstance(repo_settings, dict) else {}

    def _pick(key, default):
        val = s.get(key)
        if val is None or val == "":
            return default
        return val

    memory_limit = str(_pick("ai_job_memory_limit", config.AI_JOB_MEMORY_LIMIT))
    memory_request = str(config.AI_JOB_MEMORY_REQUEST)
    req_bytes = _parse_k8s_memory_bytes(memory_request)
    lim_bytes = _parse_k8s_memory_bytes(memory_limit)
    if req_bytes is not None and lim_bytes is not None and req_bytes > lim_bytes:
        memory_request = memory_limit

    return {
        "ai_remediation_enabled": bool(_pick("ai_remediation_enabled", config.AI_REMEDIATION_ENABLED)),
        "ai_model": str(_pick("ai_model", config.AI_MODEL)),
        "ai_fallback_model": str(_pick("ai_fallback_model", config.AI_FALLBACK_MODEL)),
        "ai_max_tokens": int(_pick("ai_max_tokens", config.AI_MAX_TOKENS)),
        "ai_max_retries": int(_pick("ai_max_retries", config.AI_MAX_RETRIES)),
        "ai_job_timeout_seconds": int(_pick("ai_job_timeout_seconds", config.AI_JOB_TIMEOUT_SECONDS)),
        "ai_job_memory_request": memory_request,
        "ai_job_memory_limit": memory_limit,
        "ai_job_node_max_old_space_mb": int(
            _pick("ai_job_node_max_old_space_mb", config.AI_JOB_NODE_MAX_OLD_SPACE_MB)
        ),
        "ai_ignore_unfixed": bool(_pick("ai_ignore_unfixed", config.AI_IGNORE_UNFIXED)),
        "fix_breaking_changes": bool(_pick("fix_breaking_changes", config.FIX_BREAKING_CHANGES)),
        "severity_threshold": str(_pick("severity_threshold", config.SEVERITY_THRESHOLD)).upper(),
        "agents_md": str(s.get("agents_md") or "")[:32768],
    }


def build_brief(repo, findings, tier1_summary="", agents_md=""):
    """Build a sanitized, serializable remediation brief for the worker Job."""
    safe_findings = []
    for item in (findings or [])[:100]:
        safe_findings.append({
            "cve": _sanitize_text(item.get("cve"), 64),
            "pkg_name": _sanitize_text(item.get("pkg_name"), 128),
            "installed_version": _sanitize_text(item.get("installed_version"), 64),
            "fixed_version": _sanitize_text(item.get("fixed_version"), 64),
            "target": _sanitize_text(item.get("target"), 256),
            "severity": _sanitize_text(item.get("severity"), 16).upper(),
            "title": _sanitize_text(item.get("title"), 200),
            "description": _sanitize_text(item.get("description"), 400),
        })

    brief = {
        "repo_name": repo["full_name"],
        "clone_url": repo.get("clone_url", f"https://github.com/{repo['full_name']}.git"),
        "default_branch": repo.get("default_branch", "main"),
        "owner_login": (repo.get("owner") or {}).get("login", ""),
        "tier1_summary": _sanitize_text(tier1_summary, 500),
        "findings": safe_findings,
    }
    if agents_md and str(agents_md).strip():
        brief["agents_md"] = str(agents_md)[:32768]
    return brief


def encode_brief(brief_dict):
    """Compress and base64-encode a brief dictionary for env-var transport."""
    raw = json.dumps(brief_dict, separators=(",", ":")).encode("utf-8")
    compressed = gzip.compress(raw)
    return base64.b64encode(compressed).decode("ascii")


def decode_brief(b64_str):
    """Decode a gzip+base64 brief payload back into a dictionary."""
    compressed = base64.b64decode(b64_str.encode("ascii"))
    raw = gzip.decompress(compressed)
    return json.loads(raw.decode("utf-8"))


def _in_cluster_auth():
    """Return (headers, verify_path) for in-cluster Kubernetes API calls."""
    if not os.path.isfile(_SA_TOKEN_PATH):
        raise RuntimeError("In-cluster ServiceAccount token not found; cannot spawn K8s Job.")
    token = open(_SA_TOKEN_PATH, "r").read().strip()
    verify = _SA_CA_PATH if os.path.isfile(_SA_CA_PATH) else True
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, verify


def count_active_remediation_jobs(namespace=None, repo_label=None):
    """Count currently active AI remediation Jobs in the namespace (optionally for one repo)."""
    ns = namespace or resolve_namespace()
    headers, verify = _in_cluster_auth()
    selector = f"app.kubernetes.io/component={_LABEL_COMPONENT}"
    if repo_label:
        selector += f",{_LABEL_REPO}={repo_label}"
    url = f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs"
    res = requests.get(
        url,
        headers=headers,
        params={"labelSelector": selector},
        verify=verify,
        timeout=config.HTTP_TIMEOUT_SECONDS,
    )
    if res.status_code != 200:
        raise RuntimeError(f"Failed to list remediation Jobs: {res.status_code} - {res.text}")

    active = 0
    for job in (res.json() or {}).get("items") or []:
        status = job.get("status") or {}
        if (status.get("active") or 0) > 0:
            active += 1
            continue
        conditions = status.get("conditions") or []
        finished = any(
            c.get("type") in ("Complete", "Failed") and c.get("status") == "True"
            for c in conditions
        )
        if not finished and status.get("completionTime") is None:
            active += 1
    return active


def build_remediation_job_manifest(
    repo,
    findings,
    tier1_summary="",
    namespace=None,
    timestamp=None,
    repo_settings=None,
):
    """Build a hardened, split-privilege batch/v1 Job manifest for AI remediation."""
    ns = namespace or resolve_namespace()
    resolved = resolve_ai_job_settings(repo_settings)
    repo_name = repo["full_name"]
    repo_label = sanitize_repo_label(repo_name)
    job_name = sanitize_job_name(repo_name, timestamp=timestamp)
    brief_b64 = encode_brief(
        build_brief(
            repo,
            findings,
            tier1_summary=tier1_summary,
            agents_md=resolved["agents_md"],
        )
    )
    image = config.AI_JOB_IMAGE

    common_container_security = {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": False,
        "capabilities": {"drop": ["ALL"]},
    }
    common_resources = {
        "requests": {
            "cpu": config.AI_JOB_CPU_REQUEST,
            "memory": resolved["ai_job_memory_request"],
        },
        "limits": {
            "cpu": config.AI_JOB_CPU_LIMIT,
            "memory": resolved["ai_job_memory_limit"],
        },
    }
    agent_env = [
        {"name": "WORKSPACE_DIR", "value": "/workspace"},
        {"name": "OPENCODE_CONFIG", "value": "/etc/opencode/opencode.json"},
        {"name": "AI_MODEL", "value": resolved["ai_model"]},
        {"name": "AI_FALLBACK_MODEL", "value": resolved["ai_fallback_model"]},
        {"name": "AI_MAX_TOKENS", "value": str(resolved["ai_max_tokens"])},
        {"name": "AI_MAX_RETRIES", "value": str(resolved["ai_max_retries"])},
        {
            "name": "AI_JOB_TIMEOUT_SECONDS",
            "value": str(resolved["ai_job_timeout_seconds"]),
        },
        {
            "name": "AI_IGNORE_UNFIXED",
            "value": str(resolved["ai_ignore_unfixed"]).lower(),
        },
        {
            "name": "AI_JOB_NODE_MAX_OLD_SPACE_MB",
            "value": str(resolved["ai_job_node_max_old_space_mb"]),
        },
        {
            "name": "FIX_BREAKING_CHANGES",
            "value": str(resolved["fix_breaking_changes"]).lower(),
        },
        {"name": "TRIVY_CACHE_DIR", "value": "/data/trivy-cache"},
        {"name": "SEVERITY_THRESHOLD", "value": resolved["severity_threshold"]},
        {"name": "PIP_NO_CACHE_DIR", "value": "1"},
        {"name": "NPM_CONFIG_CACHE", "value": "/tmp/.npm"},
        {"name": "HOME", "value": "/tmp/home"},
        {"name": "XDG_CONFIG_HOME", "value": "/tmp/home/.config"},
        {"name": "XDG_DATA_HOME", "value": "/tmp/home/.local/share"},
    ]
    if resolved["ai_job_node_max_old_space_mb"] > 0:
        agent_env.append(
            {
                "name": "NODE_OPTIONS",
                "value": f"--max-old-space-size={resolved['ai_job_node_max_old_space_mb']}",
            }
        )

    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name,
            "namespace": ns,
            "labels": {
                "app.kubernetes.io/name": _LABEL_APP,
                "app.kubernetes.io/component": _LABEL_COMPONENT,
                _LABEL_REPO: repo_label,
            },
            "annotations": {
                _ANNOTATION_REPO_NAME: repo_name,
            },
        },
        "spec": {
            "activeDeadlineSeconds": resolved["ai_job_timeout_seconds"],
            "backoffLimit": 0,
            "ttlSecondsAfterFinished": 93600,
            "template": {
                "metadata": {
                    "labels": {
                        "app.kubernetes.io/name": _LABEL_APP,
                        "app.kubernetes.io/component": _LABEL_COMPONENT,
                        _LABEL_REPO: repo_label,
                    },
                },
                "spec": {
                    "automountServiceAccountToken": False,
                    "restartPolicy": "Never",
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "runAsGroup": 1000,
                        "fsGroup": 1000,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "initContainers": [
                        {
                            "name": "clone-repo",
                            "image": image,
                            "imagePullPolicy": config.AI_JOB_IMAGE_PULL_POLICY,
                            "args": ["clone"],
                            "securityContext": common_container_security,
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "128Mi"},
                                "limits": {"cpu": "500m", "memory": "512Mi"},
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
                                {"name": "REMEDIATION_BRIEF_B64", "value": brief_b64},
                                {"name": "WORKSPACE_DIR", "value": "/workspace"},
                            ],
                            "volumeMounts": [
                                {"name": "workspace", "mountPath": "/workspace"},
                            ],
                        },
                        {
                            # Intentionally receives NO GITHUB_TOKEN, AWS_*, or MONGO_URI
                            "name": "ai-agent-loop",
                            "image": image,
                            "imagePullPolicy": config.AI_JOB_IMAGE_PULL_POLICY,
                            "args": ["remediate"],
                            "securityContext": common_container_security,
                            "resources": common_resources,
                            "envFrom": [
                                {
                                    "secretRef": {
                                        "name": config.AI_PROVIDER_SECRET,
                                        "optional": True,
                                    }
                                }
                            ],
                            "env": agent_env,
                            "volumeMounts": [
                                {"name": "workspace", "mountPath": "/workspace"},
                                {
                                    "name": "opencode-config",
                                    "mountPath": "/etc/opencode",
                                    "readOnly": True,
                                },
                                {
                                    "name": "trivy-cache",
                                    "mountPath": "/data",
                                    "readOnly": True,
                                },
                            ],
                        },
                    ],
                    "containers": [
                        {
                            # Intentionally receives NO AI provider secrets
                            "name": "pr-publisher",
                            "image": image,
                            "imagePullPolicy": config.AI_JOB_IMAGE_PULL_POLICY,
                            "args": ["publish"],
                            "securityContext": common_container_security,
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "128Mi"},
                                "limits": {"cpu": "500m", "memory": "512Mi"},
                            },
                            "env": [
                                {"name": "WORKSPACE_DIR", "value": "/workspace"},
                                {"name": "JOB_NAME", "value": job_name},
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
                                    "name": "AWS_ACCESS_KEY_ID",
                                    "valueFrom": {
                                        "secretKeyRef": {
                                            "name": "dependency-check-secrets",
                                            "key": "AWS_ACCESS_KEY_ID",
                                            "optional": True,
                                        }
                                    },
                                },
                                {
                                    "name": "AWS_SECRET_ACCESS_KEY",
                                    "valueFrom": {
                                        "secretKeyRef": {
                                            "name": "dependency-check-secrets",
                                            "key": "AWS_SECRET_ACCESS_KEY",
                                            "optional": True,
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
                                {"name": "AWS_REGION", "value": config.AWS_REGION},
                                {"name": "AWS_SNS_TOPIC_ARN", "value": config.AWS_SNS_TOPIC_ARN},
                                {"name": "MONGO_DB", "value": config.MONGO_DB},
                                {
                                    "name": "AI_REMEDIATION_COLLECTION",
                                    "value": config.AI_REMEDIATION_COLLECTION,
                                },
                                {"name": "AI_MAX_TOKENS", "value": str(resolved["ai_max_tokens"])},
                            ],
                            "volumeMounts": [
                                {"name": "workspace", "mountPath": "/workspace"},
                            ],
                        }
                    ],
                    "volumes": [
                        {"name": "workspace", "emptyDir": {"sizeLimit": "4Gi"}},
                        {
                            "name": "opencode-config",
                            "configMap": {"name": config.AI_OPENCODE_CONFIGMAP},
                        },
                        {
                            "name": "trivy-cache",
                            "persistentVolumeClaim": {"claimName": config.AI_TRIVY_PVC_NAME},
                        },
                    ],
                },
            },
        },
    }


def spawn_ai_remediation_job(repo, findings, tier1_summary="", repo_settings=None):
    """Spawn an ephemeral K8s Job for Tier-2 AI remediation if limits allow.

    Returns the created Job name, or None if skipped or disabled.
    """
    repo_name = repo["full_name"]
    resolved = resolve_ai_job_settings(repo_settings)
    if not resolved["ai_remediation_enabled"]:
        return None
    if not resolved["ai_model"]:
        logger.warning(f"[{repo_name}] AI_REMEDIATION_ENABLED is true but AI_MODEL is empty; skipping.")
        return None
    if not config.AI_JOB_IMAGE:
        logger.warning(f"[{repo_name}] AI_REMEDIATION_ENABLED is true but AI_JOB_IMAGE is empty; skipping.")
        return None

    ns = resolve_namespace()
    repo_label = sanitize_repo_label(repo_name)

    try:
        repo_active = count_active_remediation_jobs(namespace=ns, repo_label=repo_label)
        if repo_active > 0:
            logger.info(
                f"[{repo_name}] An AI remediation Job is already active in namespace '{ns}'; skipping."
            )
            return None

        total_active = count_active_remediation_jobs(namespace=ns)
        if total_active >= config.AI_MAX_CONCURRENT_JOBS:
            logger.info(
                f"[{repo_name}] Active AI remediation Jobs ({total_active}) reached "
                f"AI_MAX_CONCURRENT_JOBS ({config.AI_MAX_CONCURRENT_JOBS}); deferring."
            )
            return None

        manifest = build_remediation_job_manifest(
            repo,
            findings,
            tier1_summary=tier1_summary,
            namespace=ns,
            repo_settings=repo_settings,
        )
        job_name = manifest["metadata"]["name"]
        headers, verify = _in_cluster_auth()
        url = f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs"
        res = requests.post(
            url,
            headers=headers,
            json=manifest,
            verify=verify,
            timeout=config.HTTP_TIMEOUT_SECONDS,
        )
        if res.status_code not in (200, 201):
            logger.error(
                f"[{repo_name}] Failed to create AI remediation Job '{job_name}': "
                f"{res.status_code} - {res.text}"
            )
            return None

        logger.info(
            f"[{repo_name}] Spawned AI remediation Job '{job_name}' in namespace '{ns}' "
            f"(model={resolved['ai_model']}, max_tokens={resolved['ai_max_tokens']})."
        )
        return job_name
    except Exception as e:
        logger.error(f"[{repo_name}] Error spawning AI remediation Job: {str(e)}")
        return None


def _parse_iso_dt(value):
    if not value:
        return None
    try:
        return datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _is_job_failed(job):
    status = job.get("status") or {}
    if (status.get("failed") or 0) > 0:
        return True
    return any(
        c.get("type") == "Failed" and c.get("status") == "True"
        for c in (status.get("conditions") or [])
    )


def _find_oomkilled_container(pods):
    """Inspect pods of a failed Job; return (pod_name, container_name, terminated) or None.

    Returns None immediately if pr-publisher already exited 0 (audit/SNS already handled).
    """
    found = None
    for pod in pods or []:
        status = pod.get("status") or {}
        pod_name = (pod.get("metadata") or {}).get("name") or "unknown"
        for cs in status.get("containerStatuses") or []:
            term = ((cs.get("state") or {}).get("terminated")) or {}
            if cs.get("name") == "pr-publisher" and term.get("exitCode") == 0:
                return None

        if found is None:
            for cs in list(status.get("initContainerStatuses") or []) + list(
                status.get("containerStatuses") or []
            ):
                for state_key in ("state", "lastState"):
                    term = ((cs.get(state_key) or {}).get("terminated")) or {}
                    if term.get("reason") == "OOMKilled" or term.get("exitCode") == 137:
                        found = (pod_name, cs.get("name") or "unknown", term)
                        break
                if found is not None:
                    break
    return found


def _resolve_container_memory_limit(job, container_name):
    pod_spec = (((job.get("spec") or {}).get("template") or {}).get("spec")) or {}
    for c in list(pod_spec.get("initContainers") or []) + list(pod_spec.get("containers") or []):
        if c.get("name") == container_name:
            mem = (((c.get("resources") or {}).get("limits")) or {}).get("memory")
            if mem:
                return mem
    return config.AI_JOB_MEMORY_LIMIT


def _patch_job_annotation(ns, job_name, headers, verify, key, value):
    url = f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs/{job_name}"
    patch_headers = dict(headers)
    patch_headers["Content-Type"] = "application/merge-patch+json"
    body = {"metadata": {"annotations": {key: value}}}
    try:
        res = requests.patch(
            url,
            headers=patch_headers,
            json=body,
            verify=verify,
            timeout=config.HTTP_TIMEOUT_SECONDS,
        )
        if not (200 <= res.status_code < 300):
            logger.warning(
                f"Failed to annotate AI remediation Job '{job_name}' ({key}={value}): "
                f"{res.status_code} - {res.text}"
            )
    except Exception as e:
        logger.warning(f"Error annotating AI remediation Job '{job_name}': {str(e)}")


def _send_oom_sns_alert(repo_name, job_name, pod_name, container_name, mem_limit):
    topic_arn = config.AWS_SNS_TOPIC_ARN
    if not topic_arn or not os.getenv("AWS_ACCESS_KEY_ID"):
        return
    subject = f"[Security] AI Remediation OOMKilled: {repo_name}"[:100]
    message = (
        f"AI auto-remediation Job was terminated by OOMKilled before pr-publisher could run.\n\n"
        f"Details:\n"
        f"- Repository: {repo_name}\n"
        f"- Job: {job_name}\n"
        f"- Pod: {pod_name}\n"
        f"- Container: {container_name}\n"
        f"- Exit Code: 137 (OOMKilled)\n"
        f"- Memory Limit: {mem_limit}\n\n"
        f"Hint: Increase AI_JOB_MEMORY_LIMIT or lower AI_JOB_NODE_MAX_OLD_SPACE_MB "
        f"(keep NODE_OPTIONS ~1Gi below the container limit).\n"
    )
    try:
        client = boto3.client("sns", region_name=config.AWS_REGION)
        client.publish(TopicArn=topic_arn, Subject=subject, Message=message[:200000])
    except Exception as e:
        logger.warning(f"[{repo_name}] Failed to publish OOMKilled SNS notification: {str(e)}")


def reconcile_oomkilled_remediation_jobs(namespace=None):
    """Detect failed AI remediation Jobs terminated by OOMKilled and emit audit + SNS alerts.

    Returns a list of newly reported audit records.
    """
    if not config.AI_REMEDIATION_ENABLED:
        return []

    try:
        headers, verify = _in_cluster_auth()
    except RuntimeError:
        return []

    ns = namespace or resolve_namespace()
    selector = f"app.kubernetes.io/component={_LABEL_COMPONENT}"
    jobs_url = f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs"
    res = requests.get(
        jobs_url,
        headers=headers,
        params={"labelSelector": selector},
        verify=verify,
        timeout=config.HTTP_TIMEOUT_SECONDS,
    )
    if res.status_code != 200:
        logger.warning(
            f"Failed to list AI remediation Jobs for OOM reconciliation: "
            f"{res.status_code} - {res.text}"
        )
        return []

    reported = []
    pods_url = f"{_K8S_API_HOST}/api/v1/namespaces/{ns}/pods"
    for job in (res.json() or {}).get("items") or []:
        if not _is_job_failed(job):
            continue
        meta = job.get("metadata") or {}
        annotations = meta.get("annotations") or {}
        if annotations.get(_ANNOTATION_OOM_REPORTED) == "true":
            continue

        job_name = meta.get("name") or ""
        if not job_name:
            continue

        if has_ai_remediation_record(job_name):
            _patch_job_annotation(ns, job_name, headers, verify, _ANNOTATION_OOM_REPORTED, "true")
            continue

        pods_res = requests.get(
            pods_url,
            headers=headers,
            params={"labelSelector": f"job-name={job_name}"},
            verify=verify,
            timeout=config.HTTP_TIMEOUT_SECONDS,
        )
        if pods_res.status_code != 200:
            logger.warning(
                f"Failed to list Pods for OOM reconciliation (job={job_name}): "
                f"{pods_res.status_code} - {pods_res.text}"
            )
            return reported

        oom = _find_oomkilled_container((pods_res.json() or {}).get("items") or [])
        if oom is None:
            continue

        pod_name, container_name, term = oom
        labels = meta.get("labels") or {}
        repo_name = annotations.get(_ANNOTATION_REPO_NAME) or labels.get(_LABEL_REPO) or job_name
        mem_limit = _resolve_container_memory_limit(job, container_name)

        now_dt = datetime.datetime.now(datetime.timezone.utc)
        start_dt = _parse_iso_dt((job.get("status") or {}).get("startTime"))
        end_dt = _parse_iso_dt(term.get("finishedAt")) or now_dt
        duration_seconds = (
            round(max(0.0, (end_dt - start_dt).total_seconds()), 1) if start_dt else 0.0
        )

        record = {
            "repo_name": repo_name,
            "job_name": job_name,
            "timestamp": now_dt.isoformat().replace("+00:00", "Z"),
            "status": "FAIL",
            "model": config.AI_MODEL,
            "fallback_used": False,
            "retries": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
            "max_tokens": config.AI_MAX_TOKENS,
            "duration_seconds": duration_seconds,
            "target_cve_count": 0,
            "gates": {},
            "pr_url": "",
            "summary": "",
            "failure_reason": (
                f"Container '{container_name}' was OOMKilled (exitCode=137, "
                f"memory limit={mem_limit}) in pod '{pod_name}' before pr-publisher could run."
            ),
        }
        save_ai_remediation_record(record)
        _send_oom_sns_alert(repo_name, job_name, pod_name, container_name, mem_limit)
        _patch_job_annotation(ns, job_name, headers, verify, _ANNOTATION_OOM_REPORTED, "true")
        reported.append(record)
        logger.info(
            f"[{repo_name}] Reconciled OOMKilled AI remediation Job '{job_name}' "
            f"(pod={pod_name}, container={container_name}, limit={mem_limit})."
        )

    return reported
