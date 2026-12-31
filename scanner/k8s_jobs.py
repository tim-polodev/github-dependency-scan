"""
scanner.k8s_jobs — Spawn isolated, split-privilege Kubernetes Jobs for AI auto-remediation.

Uses the Kubernetes batch/v1 REST API directly via `requests` and the Pod's
in-cluster ServiceAccount token (no external Kubernetes Python SDK required).
"""
import base64
import copy
import datetime
import gzip
import hashlib
import json
import math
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
_LABEL_SCAN_COMPONENT = "parallel-scanner"
_LABEL_REPO = "dependency-check/repo"
_ANNOTATION_REPO_NAME = "dependency-check/repo-name"
_ANNOTATION_OOM_REPORTED = "dependency-check/oom-reported"

_NON_RFC1123_RE = re.compile(r"[^a-z0-9-]+")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def is_in_cluster():
    """Return True when running inside a Kubernetes Pod with a mounted SA token."""
    return os.path.isfile(_SA_TOKEN_PATH)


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


_MEMORY_QTY_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|K|M|G|T)?$")
_CPU_QTY_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(m|n)?$")


def _parse_k8s_cpu_millicores(qty):
    """Parse a Kubernetes CPU quantity string into integer millicores, or None."""
    if qty is None or qty == "":
        return None
    match = _CPU_QTY_RE.match(str(qty).strip())
    if not match:
        return None
    val = float(match.group(1))
    unit = match.group(2)
    if unit == "m":
        return int(round(val))
    if unit == "n":
        return int(round(val / 1_000_000))
    return int(round(val * 1000))


def _parse_k8s_memory_bytes(qty):
    """Parse a Kubernetes memory quantity string to bytes, or None."""
    if qty is None or qty == "":
        return None
    match = _MEMORY_QTY_RE.match(str(qty).strip())
    if not match:
        return None
    num = float(match.group(1))
    unit = match.group(2) or ""
    mult = {
        "": 1,
        "Ki": 1024,
        "Mi": 1024 ** 2,
        "Gi": 1024 ** 3,
        "Ti": 1024 ** 4,
        "K": 1000,
        "M": 1000 ** 2,
        "G": 1000 ** 3,
        "T": 1000 ** 4,
    }[unit]
    return int(round(num * mult))


def _pod_effective_requests(pod):
    """Compute Kubernetes effective CPU (m) and memory (bytes) requests for a pod."""
    spec = pod.get("spec") or {}
    c_cpu = 0
    c_mem = 0
    for container in spec.get("containers") or []:
        reqs = (container.get("resources") or {}).get("requests") or {}
        c_cpu += _parse_k8s_cpu_millicores(reqs.get("cpu")) or 0
        c_mem += _parse_k8s_memory_bytes(reqs.get("memory")) or 0

    max_init_cpu = 0
    max_init_mem = 0
    for init_c in spec.get("initContainers") or []:
        reqs = (init_c.get("resources") or {}).get("requests") or {}
        max_init_cpu = max(max_init_cpu, _parse_k8s_cpu_millicores(reqs.get("cpu")) or 0)
        max_init_mem = max(max_init_mem, _parse_k8s_memory_bytes(reqs.get("memory")) or 0)

    return max(c_cpu, max_init_cpu), max(c_mem, max_init_mem)


def _is_node_ready_schedulable(node):
    if (node.get("spec") or {}).get("unschedulable"):
        return False
    conditions = (node.get("status") or {}).get("conditions") or []
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)


def _is_pod_unschedulable(pod):
    status = pod.get("status") or {}
    if status.get("phase") != "Pending":
        return False
    for cond in status.get("conditions") or []:
        if (
            cond.get("type") == "PodScheduled"
            and cond.get("status") == "False"
            and cond.get("reason") == "Unschedulable"
        ):
            return True
    return False


def _extract_namespace_quota_remaining(quotas):
    """Return remaining (cpu_millicores, mem_bytes, max_pods) across ResourceQuotas (None if unconstrained)."""
    rem_cpu = None
    rem_mem = None
    rem_pods = None
    for rq in quotas or []:
        status = rq.get("status") or {}
        hard = status.get("hard") or {}
        used = status.get("used") or {}

        for key in ("requests.cpu", "cpu"):
            if key in hard:
                h = _parse_k8s_cpu_millicores(hard.get(key))
                u = _parse_k8s_cpu_millicores(used.get(key)) or 0
                if h is not None:
                    diff = max(0, h - u)
                    rem_cpu = diff if rem_cpu is None else min(rem_cpu, diff)

        for key in ("requests.memory", "memory"):
            if key in hard:
                h = _parse_k8s_memory_bytes(hard.get(key))
                u = _parse_k8s_memory_bytes(used.get(key)) or 0
                if h is not None:
                    diff = max(0, h - u)
                    rem_mem = diff if rem_mem is None else min(rem_mem, diff)

        if "pods" in hard:
            try:
                h = int(str(hard["pods"]).strip())
                u = int(str(used.get("pods") or 0).strip())
                diff = max(0, h - u)
                rem_pods = diff if rem_pods is None else min(rem_pods, diff)
            except ValueError:
                pass
    return rem_cpu, rem_mem, rem_pods


def get_cluster_capacity(namespace=None):
    """Query Kubernetes capacity using cluster nodes/pods with automatic quota/backpressure fallback."""
    ns = namespace or resolve_namespace()
    if not is_in_cluster():
        return {
            "mode": "local",
            "namespace": ns,
            "nodes_ready": 0,
            "allocatable_cpu_m": None,
            "allocatable_mem_bytes": None,
            "requested_cpu_m": None,
            "requested_mem_bytes": None,
            "quota_remaining_cpu_m": None,
            "quota_remaining_mem_bytes": None,
            "quota_remaining_pods": None,
            "pending_unschedulable_pods": 0,
        }

    headers, verify = _in_cluster_auth()
    alloc_cpu = None
    alloc_mem = None
    req_cpu = None
    req_mem = None
    nodes_ready = 0
    mode = "cluster"

    try:
        nodes_res = requests.get(
            f"{_K8S_API_HOST}/api/v1/nodes",
            headers=headers,
            verify=verify,
            timeout=config.HTTP_TIMEOUT_SECONDS,
        )
        pods_res = requests.get(
            f"{_K8S_API_HOST}/api/v1/pods",
            headers=headers,
            params={"fieldSelector": "status.phase!=Succeeded,status.phase!=Failed"},
            verify=verify,
            timeout=config.HTTP_TIMEOUT_SECONDS,
        )
        if nodes_res.status_code == 200 and pods_res.status_code == 200:
            alloc_cpu = 0
            alloc_mem = 0
            for node in (nodes_res.json() or {}).get("items") or []:
                if not _is_node_ready_schedulable(node):
                    continue
                nodes_ready += 1
                alloc = (node.get("status") or {}).get("allocatable") or {}
                alloc_cpu += _parse_k8s_cpu_millicores(alloc.get("cpu")) or 0
                alloc_mem += _parse_k8s_memory_bytes(alloc.get("memory")) or 0

            req_cpu = 0
            req_mem = 0
            for pod in (pods_res.json() or {}).get("items") or []:
                p_cpu, p_mem = _pod_effective_requests(pod)
                req_cpu += p_cpu
                req_mem += p_mem
        elif nodes_res.status_code == 403 or pods_res.status_code == 403:
            logger.info("Cluster-wide node/pod list returned 403; falling back to namespace quota + backpressure.")
            mode = "quota_backpressure"
        else:
            logger.warning(
                f"Unexpected status querying cluster capacity (nodes={nodes_res.status_code}, "
                f"pods={pods_res.status_code}); falling back to quota + backpressure."
            )
            mode = "quota_backpressure"
    except Exception as e:
        logger.warning(f"Error querying cluster capacity: {e}; falling back to quota + backpressure.")
        mode = "quota_backpressure"

    pending_unschedulable = 0
    quota_cpu = None
    quota_mem = None
    quota_pods = None

    try:
        ns_pods_res = requests.get(
            f"{_K8S_API_HOST}/api/v1/namespaces/{ns}/pods",
            headers=headers,
            params={"labelSelector": f"app.kubernetes.io/name={_LABEL_APP}"},
            verify=verify,
            timeout=config.HTTP_TIMEOUT_SECONDS,
        )
        if ns_pods_res.status_code == 200:
            for pod in (ns_pods_res.json() or {}).get("items") or []:
                if _is_pod_unschedulable(pod):
                    pending_unschedulable += 1
    except Exception as e:
        logger.warning(f"Failed to check pending pods in namespace '{ns}': {e}")

    try:
        rq_res = requests.get(
            f"{_K8S_API_HOST}/api/v1/namespaces/{ns}/resourcequotas",
            headers=headers,
            verify=verify,
            timeout=config.HTTP_TIMEOUT_SECONDS,
        )
        if rq_res.status_code == 200:
            quota_cpu, quota_mem, quota_pods = _extract_namespace_quota_remaining(
                (rq_res.json() or {}).get("items") or []
            )
    except Exception as e:
        logger.warning(f"Failed to check ResourceQuotas in namespace '{ns}': {e}")

    return {
        "mode": mode,
        "namespace": ns,
        "nodes_ready": nodes_ready,
        "allocatable_cpu_m": alloc_cpu,
        "allocatable_mem_bytes": alloc_mem,
        "requested_cpu_m": req_cpu,
        "requested_mem_bytes": req_mem,
        "quota_remaining_cpu_m": quota_cpu,
        "quota_remaining_mem_bytes": quota_mem,
        "quota_remaining_pods": quota_pods,
        "pending_unschedulable_pods": pending_unschedulable,
    }


def compute_available_job_slots(
    cpu_request,
    mem_request,
    active_jobs,
    hard_cap,
    capacity=None,
    namespace=None,
):
    """Compute how many new Jobs can safely be spawned given cluster headroom and hard_cap."""
    cap = capacity if capacity is not None else get_cluster_capacity(namespace=namespace)
    job_cpu_m = max(1, _parse_k8s_cpu_millicores(cpu_request) or 200)
    job_mem_b = max(1, _parse_k8s_memory_bytes(mem_request) or 256 * 1024 ** 2)
    active = max(0, int(active_jobs or 0))
    cap_limit = max(0, int(hard_cap or 0))
    hard_remaining = max(0, cap_limit - active)

    pending_unsched = int(cap.get("pending_unschedulable_pods") or 0)
    backpressure_active = pending_unsched > 0
    if backpressure_active:
        return {
            "mode": cap.get("mode", "unknown"),
            "available_new_slots": 0,
            "capacity_slots": 0,
            "hard_cap": cap_limit,
            "active_jobs": active,
            "hard_remaining": hard_remaining,
            "backpressure_active": True,
            "pending_unschedulable_pods": pending_unsched,
            "reason": f"{pending_unsched} unschedulable Pending pod(s) detected",
        }

    capacity_slots = hard_remaining
    avail_cpu_m = None
    avail_mem_b = None

    if cap.get("mode") == "cluster" and cap.get("allocatable_cpu_m") is not None and cap.get("allocatable_mem_bytes") is not None:
        alloc_cpu = int(cap["allocatable_cpu_m"])
        alloc_mem = int(cap["allocatable_mem_bytes"])
        req_cpu = int(cap.get("requested_cpu_m") or 0)
        req_mem = int(cap.get("requested_mem_bytes") or 0)

        reserve_cpu = max(
            int(math.ceil(alloc_cpu * (max(0, config.CLUSTER_CPU_RESERVE_PERCENT) / 100.0))),
            max(0, config.CLUSTER_CPU_RESERVE_MILLICORES),
        )
        reserve_mem = max(
            int(math.ceil(alloc_mem * (max(0, config.CLUSTER_MEM_RESERVE_PERCENT) / 100.0))),
            max(0, config.CLUSTER_MEM_RESERVE_MIB) * 1024 ** 2,
        )

        raw_free_cpu = max(0, alloc_cpu - req_cpu)
        raw_free_mem = max(0, alloc_mem - req_mem)
        avail_cpu_m = max(0, raw_free_cpu - reserve_cpu)
        avail_mem_b = max(0, raw_free_mem - reserve_mem)

        cpu_slots = avail_cpu_m // job_cpu_m
        mem_slots = avail_mem_b // job_mem_b
        capacity_slots = min(cpu_slots, mem_slots)

        # Single-job deadlock guard: if nothing is running and raw free space fits one job, allow 1.
        if active == 0 and capacity_slots == 0 and raw_free_cpu >= job_cpu_m and raw_free_mem >= job_mem_b:
            capacity_slots = 1

    # Also bound by namespace ResourceQuota remaining headroom if present.
    if cap.get("quota_remaining_cpu_m") is not None:
        capacity_slots = min(capacity_slots, int(cap["quota_remaining_cpu_m"]) // job_cpu_m)
    if cap.get("quota_remaining_mem_bytes") is not None:
        capacity_slots = min(capacity_slots, int(cap["quota_remaining_mem_bytes"]) // job_mem_b)
    if cap.get("quota_remaining_pods") is not None:
        capacity_slots = min(capacity_slots, max(0, int(cap["quota_remaining_pods"])))

    available = max(0, min(hard_remaining, capacity_slots))
    reason = "ok"
    if hard_remaining == 0:
        reason = f"hard cap reached ({active}/{cap_limit})"
    elif capacity_slots == 0:
        reason = "insufficient cluster/quota headroom after safety reserve"

    return {
        "mode": cap.get("mode", "unknown"),
        "available_new_slots": available,
        "capacity_slots": max(0, capacity_slots),
        "hard_cap": cap_limit,
        "active_jobs": active,
        "hard_remaining": hard_remaining,
        "available_cpu_m": avail_cpu_m,
        "available_mem_bytes": avail_mem_b,
        "backpressure_active": False,
        "pending_unschedulable_pods": 0,
        "reason": reason,
    }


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
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    common_resources = {
        "requests": {
            "cpu": config.AI_JOB_CPU_REQUEST,
            "memory": resolved["ai_job_memory_request"],
            "ephemeral-storage": config.AI_JOB_EPHEMERAL_STORAGE_REQUEST,
        },
        "limits": {
            "cpu": config.AI_JOB_CPU_LIMIT,
            "memory": resolved["ai_job_memory_limit"],
            "ephemeral-storage": config.AI_JOB_EPHEMERAL_STORAGE_LIMIT,
        },
    }
    use_llm_proxy = bool(config.AI_LLM_PROXY_ENABLED or config.AI_LLM_PROXY_URL)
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
        {"name": "TMPDIR", "value": "/tmp"},
        {"name": "HOME", "value": "/tmp/home"},
        {"name": "XDG_CONFIG_HOME", "value": "/tmp/home/.config"},
        {"name": "XDG_DATA_HOME", "value": "/tmp/home/.local/share"},
    ]
    if config.AI_LLM_PROXY_URL:
        agent_env.append({"name": "AI_LLM_PROXY_URL", "value": config.AI_LLM_PROXY_URL})
    if resolved["ai_job_node_max_old_space_mb"] > 0:
        agent_env.append(
            {
                "name": "NODE_OPTIONS",
                "value": f"--max-old-space-size={resolved['ai_job_node_max_old_space_mb']}",
            }
        )

    agent_container = {
        # Zero-secret when LLM proxy is enabled; never receives GITHUB_TOKEN, AWS_*, or MONGO_URI
        "name": "ai-agent-loop",
        "image": image,
        "imagePullPolicy": config.AI_JOB_IMAGE_PULL_POLICY,
        "args": ["remediate"],
        "securityContext": common_container_security,
        "resources": common_resources,
        "env": agent_env,
        "volumeMounts": [
            {"name": "workspace", "mountPath": "/workspace"},
            {"name": "tmp", "mountPath": "/tmp"},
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
    }
    if not use_llm_proxy:
        agent_container["envFrom"] = [
            {
                "secretRef": {
                    "name": config.AI_PROVIDER_SECRET,
                    "optional": True,
                }
            }
        ]

    pod_spec = {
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
                    "requests": {
                        "cpu": "100m",
                        "memory": "128Mi",
                        "ephemeral-storage": "256Mi",
                    },
                    "limits": {
                        "cpu": "500m",
                        "memory": "512Mi",
                        "ephemeral-storage": "1Gi",
                    },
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
                    {"name": "TMPDIR", "value": "/tmp"},
                    {"name": "HOME", "value": "/tmp/home"},
                ],
                "volumeMounts": [
                    {"name": "workspace", "mountPath": "/workspace"},
                    {"name": "tmp", "mountPath": "/tmp"},
                ],
            },
            agent_container,
        ],
        "containers": [
            {
                # Intentionally receives NO AI provider secrets and re-verifies in a clean clone
                "name": "pr-publisher",
                "image": image,
                "imagePullPolicy": config.AI_JOB_IMAGE_PULL_POLICY,
                "args": ["publish"],
                "securityContext": common_container_security,
                "resources": {
                    "requests": {
                        "cpu": "100m",
                        "memory": "128Mi",
                        "ephemeral-storage": "256Mi",
                    },
                    "limits": {
                        "cpu": "500m",
                        "memory": "512Mi",
                        "ephemeral-storage": "3Gi",
                    },
                },
                "env": [
                    {"name": "WORKSPACE_DIR", "value": "/workspace"},
                    {"name": "JOB_NAME", "value": job_name},
                    {"name": "REMEDIATION_BRIEF_B64", "value": brief_b64},
                    {"name": "TRIVY_CACHE_DIR", "value": "/data/trivy-cache"},
                    {
                        "name": "AI_IGNORE_UNFIXED",
                        "value": str(resolved["ai_ignore_unfixed"]).lower(),
                    },
                    {"name": "TMPDIR", "value": "/tmp"},
                    {"name": "HOME", "value": "/tmp/home"},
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
                    {"name": "tmp", "mountPath": "/tmp"},
                    {
                        "name": "trivy-cache",
                        "mountPath": "/data",
                        "readOnly": True,
                    },
                ],
            }
        ],
        "volumes": [
            {"name": "workspace", "emptyDir": {"sizeLimit": "4Gi"}},
            {"name": "tmp", "emptyDir": {"sizeLimit": "3Gi"}},
            {
                "name": "opencode-config",
                "configMap": {"name": config.AI_OPENCODE_CONFIGMAP},
            },
            {
                "name": "trivy-cache",
                "persistentVolumeClaim": {"claimName": config.AI_TRIVY_PVC_NAME},
            },
        ],
    }
    if config.AI_JOB_RUNTIME_CLASS:
        pod_spec["runtimeClassName"] = config.AI_JOB_RUNTIME_CLASS
    if config.JOB_PRIORITY_CLASS_NAME:
        pod_spec["priorityClassName"] = config.JOB_PRIORITY_CLASS_NAME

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
                "spec": pod_spec,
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

        if config.AI_CONCURRENCY_MODE == "dynamic" and is_in_cluster():
            slot_info = compute_available_job_slots(
                cpu_request=config.AI_JOB_CPU_REQUEST,
                mem_request=resolved["ai_job_memory_request"],
                active_jobs=total_active,
                hard_cap=config.AI_MAX_CONCURRENT_JOBS,
                namespace=ns,
            )
            if slot_info["available_new_slots"] < 1:
                logger.info(
                    f"[{repo_name}] Deferring AI remediation Job due to cluster availability "
                    f"(mode={slot_info['mode']}, reason={slot_info['reason']})."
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


# ── Parallel per-repo scanner Jobs ────────────────────────────────────────────

def sanitize_scan_job_name(repo_name, timestamp=None):
    """Build an RFC 1123 compliant Kubernetes Job name for a parallel repo scan (<= 63 chars)."""
    if timestamp is None:
        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    prefix = "scan-"
    ts_part = f"-{timestamp}"
    slug = _NON_RFC1123_RE.sub("-", (repo_name or "repo").lower()).strip("-") or "repo"
    digest = hashlib.sha256((repo_name or "repo").encode("utf-8")).hexdigest()[:6]
    max_slug = 63 - len(prefix) - len(digest) - 1 - len(ts_part)
    slug = slug[:max(1, max_slug)].rstrip("-") or "r"
    return f"{prefix}{slug}-{digest}{ts_part}"


def _upsert_env_entry(env_list, name, value):
    for item in env_list:
        if item.get("name") == name:
            item.pop("valueFrom", None)
            item["value"] = value
            return
    env_list.append({"name": name, "value": value})


def load_scanner_cronjob_template(namespace=None):
    """Load the CronJob jobTemplate spec once for reuse across parallel fan-out."""
    if not is_in_cluster():
        return None
    ns = namespace or resolve_namespace()
    headers, verify = _in_cluster_auth()
    url = f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/cronjobs/{config.SCANNER_CRONJOB_NAME}"
    res = requests.get(url, headers=headers, verify=verify, timeout=config.HTTP_TIMEOUT_SECONDS)
    if res.status_code != 200:
        logger.warning(
            f"Failed to load CronJob '{config.SCANNER_CRONJOB_NAME}' template: "
            f"{res.status_code} - {res.text[:200]}"
        )
        return None
    return ((res.json() or {}).get("spec") or {}).get("jobTemplate", {}).get("spec")


def _default_scanner_job_spec():
    return {
        "activeDeadlineSeconds": config.SCAN_JOB_TIMEOUT_SECONDS,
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
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "scanner",
                        "image": config.SCANNER_JOB_IMAGE,
                        "imagePullPolicy": "IfNotPresent",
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
                        "volumeMounts": [{"name": "nvd-database-cache", "mountPath": "/data"}],
                    }
                ],
                "volumes": [
                    {"name": "nvd-database-cache", "emptyDir": {"sizeLimit": "2Gi"}},
                ],
            },
        },
    }


def build_repo_scan_job_manifest(repo, namespace=None, timestamp=None, template_job_spec=None):
    """Build a hardened ephemeral batch/v1 Job manifest for scanning a single repo in parallel."""
    ns = namespace or resolve_namespace()
    repo_name = repo["full_name"]
    repo_label = sanitize_repo_label(repo_name)
    job_name = sanitize_scan_job_name(repo_name, timestamp=timestamp)

    job_spec = copy.deepcopy(template_job_spec) if isinstance(template_job_spec, dict) else _default_scanner_job_spec()
    job_spec["activeDeadlineSeconds"] = config.SCAN_JOB_TIMEOUT_SECONDS
    job_spec["backoffLimit"] = 0
    job_spec["ttlSecondsAfterFinished"] = 86400

    tmpl = job_spec.setdefault("template", {})
    tmpl_meta = tmpl.setdefault("metadata", {})
    tmpl_labels = tmpl_meta.setdefault("labels", {})
    tmpl_labels.update({
        "app.kubernetes.io/name": _LABEL_APP,
        "app.kubernetes.io/component": _LABEL_SCAN_COMPONENT,
        _LABEL_REPO: repo_label,
    })

    pod_spec = tmpl.setdefault("spec", {})
    pod_spec["restartPolicy"] = "Never"
    pod_sec = pod_spec.setdefault("securityContext", {})
    pod_sec.update({
        "runAsNonRoot": True,
        "runAsUser": 1000,
        "runAsGroup": 1000,
        "fsGroup": 1000,
        "seccompProfile": {"type": "RuntimeDefault"},
    })
    if config.JOB_PRIORITY_CLASS_NAME:
        pod_spec["priorityClassName"] = config.JOB_PRIORITY_CLASS_NAME

    # Strip root volume-permissions initContainer so workers satisfy PSA restricted
    if pod_spec.get("initContainers"):
        pod_spec["initContainers"] = [
            ic for ic in pod_spec["initContainers"] if ic.get("name") != "volume-permissions"
        ]

    containers = pod_spec.get("containers") or []
    scanner_c = next((c for c in containers if c.get("name") == "scanner"), containers[0] if containers else None)
    if scanner_c is None:
        raise RuntimeError("Scanner job template contains no scanner container.")

    scanner_c["securityContext"] = {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    scanner_c["resources"] = {
        "requests": {
            "cpu": config.SCAN_JOB_CPU_REQUEST,
            "memory": config.SCAN_JOB_MEMORY_REQUEST,
            "ephemeral-storage": config.SCAN_JOB_EPHEMERAL_STORAGE_REQUEST,
        },
        "limits": {
            "cpu": config.SCAN_JOB_CPU_LIMIT,
            "memory": config.SCAN_JOB_MEMORY_LIMIT,
            "ephemeral-storage": config.SCAN_JOB_EPHEMERAL_STORAGE_LIMIT,
        },
    }

    env_list = scanner_c.setdefault("env", [])
    _upsert_env_entry(env_list, "GITHUB_REPOS", repo_name)
    _upsert_env_entry(env_list, "PARALLEL_SCAN_WORKER", "true")
    _upsert_env_entry(env_list, "PARALLEL_SCAN_ENABLED", "false")
    _upsert_env_entry(env_list, "PRESERVE_REPOS", "false")
    _upsert_env_entry(env_list, "SCAN_TRIGGER_MODE", "scheduled_parallel")
    _upsert_env_entry(env_list, "SCAN_JOB_NAME", job_name)
    _upsert_env_entry(env_list, "SKIP_SNS_ALERT", "true")
    _upsert_env_entry(env_list, "SKIP_EXECUTION_LOG", "true")
    _upsert_env_entry(
        env_list,
        "SKIP_TRIVY_DB_UPDATE",
        "true" if config.SCAN_WORKER_MOUNT_TRIVY_PVC else "false",
    )
    _upsert_env_entry(env_list, "TMPDIR", "/tmp")
    _upsert_env_entry(env_list, "HOME", "/tmp/home")

    mounts = scanner_c.setdefault("volumeMounts", [])
    if not any(m.get("name") == "tmp" for m in mounts):
        mounts.append({"name": "tmp", "mountPath": "/tmp"})
    if not any(m.get("mountPath") == "/data" for m in mounts):
        mounts.append({"name": "nvd-database-cache", "mountPath": "/data"})

    volumes = pod_spec.setdefault("volumes", [])
    if not any(v.get("name") == "tmp" for v in volumes):
        volumes.append({"name": "tmp", "emptyDir": {"sizeLimit": "2Gi"}})

    if not config.SCAN_WORKER_MOUNT_TRIVY_PVC:
        # Replace RWO PVC with ephemeral emptyDir so multi-node parallel scans never hit Multi-Attach
        replaced = False
        for vol in volumes:
            if vol.get("name") == "nvd-database-cache" or "persistentVolumeClaim" in vol:
                vol.pop("persistentVolumeClaim", None)
                vol["emptyDir"] = {"sizeLimit": "3Gi"}
                replaced = True
        if not replaced:
            volumes.append({"name": "nvd-database-cache", "emptyDir": {"sizeLimit": "3Gi"}})

    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name,
            "namespace": ns,
            "labels": {
                "app.kubernetes.io/name": _LABEL_APP,
                "app.kubernetes.io/component": _LABEL_SCAN_COMPONENT,
                _LABEL_REPO: repo_label,
            },
            "annotations": {
                _ANNOTATION_REPO_NAME: repo_name,
                "dependency-check/trigger-mode": "scheduled_parallel",
            },
        },
        "spec": job_spec,
    }


def count_active_scan_jobs(namespace=None):
    """Count currently active parallel/manual scan Jobs in the namespace."""
    ns = namespace or resolve_namespace()
    headers, verify = _in_cluster_auth()
    url = f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs"
    res = requests.get(
        url,
        headers=headers,
        params={"labelSelector": f"app.kubernetes.io/name={_LABEL_APP}"},
        verify=verify,
        timeout=config.HTTP_TIMEOUT_SECONDS,
    )
    if res.status_code != 200:
        raise RuntimeError(f"Failed to list scan Jobs: {res.status_code} - {res.text}")

    active = 0
    for job in (res.json() or {}).get("items") or []:
        comp = ((job.get("metadata") or {}).get("labels") or {}).get("app.kubernetes.io/component")
        if comp not in (_LABEL_SCAN_COMPONENT, "manual-scanner"):
            continue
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


def spawn_repo_scan_job(repo, namespace=None, template_job_spec=None):
    """Create a parallel per-repo scan Job and return its Job name, or None on error."""
    repo_name = repo["full_name"]
    ns = namespace or resolve_namespace()
    try:
        manifest = build_repo_scan_job_manifest(
            repo,
            namespace=ns,
            template_job_spec=template_job_spec,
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
                f"[{repo_name}] Failed to create parallel scan Job '{job_name}': "
                f"{res.status_code} - {res.text[:300]}"
            )
            return None
        logger.info(f"[{repo_name}] Spawned parallel scan Job '{job_name}' in namespace '{ns}'.")
        return job_name
    except Exception as e:
        logger.error(f"[{repo_name}] Error spawning parallel scan Job: {str(e)}")
        return None


def get_k8s_job_status(job_name, namespace=None):
    """Return 'PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED', or 'UNKNOWN' for a K8s Job."""
    if not is_in_cluster() or not job_name:
        return "UNKNOWN"
    ns = namespace or resolve_namespace()
    try:
        headers, verify = _in_cluster_auth()
        res = requests.get(
            f"{_K8S_API_HOST}/apis/batch/v1/namespaces/{ns}/jobs/{job_name}",
            headers=headers,
            verify=verify,
            timeout=config.HTTP_TIMEOUT_SECONDS,
        )
        if res.status_code == 404:
            return "FAILED"
        if res.status_code != 200:
            return "UNKNOWN"
        status = (res.json() or {}).get("status") or {}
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
    except Exception as e:
        logger.warning(f"Failed to get status for K8s Job '{job_name}': {e}")
        return "UNKNOWN"
