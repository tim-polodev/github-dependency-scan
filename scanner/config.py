"""
scanner.config — Environment variable loading and global constants.

All configuration is resolved at import time from environment variables.
Import individual constants directly:

    from scanner.config import GITHUB_TOKEN, SEVERITY_THRESHOLD
"""
import os
import sys

from scanner.logging_setup import logger


def get_env_var(name, default=None, required=False):
    val = os.getenv(name, default)
    if required and not val:
        logger.error(f"Missing required environment variable: {name}")
        sys.exit(1)
    return val


def validate_scanner_config():
    """Validate environment variables required for the main scanner entrypoint."""
    missing = []
    if not (os.getenv("GITHUB_TOKEN") or GITHUB_TOKEN):
        missing.append("GITHUB_TOKEN")
    if not (os.getenv("AWS_SNS_TOPIC_ARN") or AWS_SNS_TOPIC_ARN):
        missing.append("AWS_SNS_TOPIC_ARN")
    if missing:
        for name in missing:
            logger.error(f"Missing required environment variable: {name}")
        sys.exit(1)


# ── GitHub ────────────────────────────────────────────────────────────────────
GITHUB_TOKEN = get_env_var("GITHUB_TOKEN", "")
GITHUB_USER = get_env_var("GITHUB_USER")
GITHUB_ORG = get_env_var("GITHUB_ORG")
# Comma-separated list e.g. "owner/repo1,owner/repo2"
GITHUB_REPOS = get_env_var("GITHUB_REPOS")
SKIP_ARCHIVED_REPOS = get_env_var("SKIP_ARCHIVED_REPOS", "true").lower() == "true"
SKIP_FORKED_REPOS = get_env_var("SKIP_FORKED_REPOS", "true").lower() == "true"

# ── Scanning ──────────────────────────────────────────────────────────────────
SEVERITY_THRESHOLD = get_env_var("SEVERITY_THRESHOLD", "HIGH").upper()
DATA_DIR = get_env_var("DATA_DIR", "/data")
TRIVY_CACHE_DIR = get_env_var("TRIVY_CACHE_DIR", os.path.join(DATA_DIR, "trivy-cache"))

# ── Timeouts & Log Limits ─────────────────────────────────────────────────────
CMD_TIMEOUT_SECONDS = int(get_env_var("CMD_TIMEOUT_SECONDS", "600"))
HTTP_TIMEOUT_SECONDS = int(get_env_var("HTTP_TIMEOUT_SECONDS", "30"))
MAX_LOG_BUFFER_CHARS = int(get_env_var("MAX_LOG_BUFFER_CHARS", "1048576"))
MAX_STAGE_LOG_CHARS = int(get_env_var("MAX_STAGE_LOG_CHARS", "65536"))

# ── Trigger Controls ──────────────────────────────────────────────────────────
FORCE_NEW_PR = get_env_var("FORCE_NEW_PR", "false").lower() == "true"
SKIP_REMEDIATION = get_env_var("SKIP_REMEDIATION", "false").lower() == "true"
SCAN_TRIGGER_MODE = get_env_var("SCAN_TRIGGER_MODE", "scheduled")
SCAN_JOB_NAME = get_env_var("SCAN_JOB_NAME", "")

# ── AWS ───────────────────────────────────────────────────────────────────────
AWS_REGION = get_env_var("AWS_REGION", "us-east-1")
AWS_SNS_TOPIC_ARN = get_env_var("AWS_SNS_TOPIC_ARN", "")

# ── Storage & Remediation ─────────────────────────────────────────────────────
PRESERVE_REPOS = get_env_var("PRESERVE_REPOS", "false").lower() == "true"
FIX_BREAKING_CHANGES = get_env_var("FIX_BREAKING_CHANGES", "false").lower() == "true"

# ── Parallel Scanning & Cluster Capacity ──────────────────────────────────────
PARALLEL_SCAN_ENABLED = get_env_var("PARALLEL_SCAN_ENABLED", "false").lower() == "true"
PARALLEL_SCAN_WORKER = get_env_var("PARALLEL_SCAN_WORKER", "false").lower() == "true"
SKIP_TRIVY_DB_UPDATE = get_env_var("SKIP_TRIVY_DB_UPDATE", "false").lower() == "true"
SKIP_SNS_ALERT = get_env_var("SKIP_SNS_ALERT", "false").lower() == "true"
SKIP_EXECUTION_LOG = get_env_var("SKIP_EXECUTION_LOG", "false").lower() == "true"
MAX_CONCURRENT_SCAN_JOBS = int(get_env_var("MAX_CONCURRENT_SCAN_JOBS", "4"))
SCAN_JOB_CPU_REQUEST = get_env_var("SCAN_JOB_CPU_REQUEST", "200m")
SCAN_JOB_CPU_LIMIT = get_env_var("SCAN_JOB_CPU_LIMIT", "1000m")
SCAN_JOB_MEMORY_REQUEST = get_env_var("SCAN_JOB_MEMORY_REQUEST", "256Mi")
SCAN_JOB_MEMORY_LIMIT = get_env_var("SCAN_JOB_MEMORY_LIMIT", "1Gi")
SCAN_JOB_EPHEMERAL_STORAGE_REQUEST = get_env_var("SCAN_JOB_EPHEMERAL_STORAGE_REQUEST", "256Mi")
SCAN_JOB_EPHEMERAL_STORAGE_LIMIT = get_env_var("SCAN_JOB_EPHEMERAL_STORAGE_LIMIT", "2Gi")
SCAN_JOB_TIMEOUT_SECONDS = int(get_env_var("SCAN_JOB_TIMEOUT_SECONDS", "1800"))
SCAN_FANOUT_POLL_SECONDS = int(get_env_var("SCAN_FANOUT_POLL_SECONDS", "10"))
SCAN_FANOUT_MAX_WAIT_SECONDS = int(get_env_var("SCAN_FANOUT_MAX_WAIT_SECONDS", "3300"))
SCANNER_CRONJOB_NAME = get_env_var("SCANNER_CRONJOB_NAME", "dependency-scanner")
SCANNER_JOB_IMAGE = get_env_var("SCANNER_JOB_IMAGE", "")
SCAN_WORKER_MOUNT_TRIVY_PVC = get_env_var("SCAN_WORKER_MOUNT_TRIVY_PVC", "false").lower() == "true"

CLUSTER_CPU_RESERVE_PERCENT = int(get_env_var("CLUSTER_CPU_RESERVE_PERCENT", "20"))
CLUSTER_MEM_RESERVE_PERCENT = int(get_env_var("CLUSTER_MEM_RESERVE_PERCENT", "20"))
CLUSTER_CPU_RESERVE_MILLICORES = int(get_env_var("CLUSTER_CPU_RESERVE_MILLICORES", "500"))
CLUSTER_MEM_RESERVE_MIB = int(get_env_var("CLUSTER_MEM_RESERVE_MIB", "512"))
JOB_PRIORITY_CLASS_NAME = get_env_var("JOB_PRIORITY_CLASS_NAME", "")

# ── AI Auto-Remediation (Provider-Agnostic OpenCode + K8s Jobs) ───────────────
AI_REMEDIATION_ENABLED = get_env_var("AI_REMEDIATION_ENABLED", "false").lower() == "true"
AI_MODEL = get_env_var("AI_MODEL", "")
AI_FALLBACK_MODEL = get_env_var("AI_FALLBACK_MODEL", "")
AI_MAX_TOKENS = int(get_env_var("AI_MAX_TOKENS", "500000"))
AI_MAX_RETRIES = int(get_env_var("AI_MAX_RETRIES", "3"))
AI_MAX_CONCURRENT_JOBS = int(get_env_var("AI_MAX_CONCURRENT_JOBS", "1"))
AI_CONCURRENCY_MODE = get_env_var("AI_CONCURRENCY_MODE", "dynamic").lower()
AI_JOB_TIMEOUT_SECONDS = int(get_env_var("AI_JOB_TIMEOUT_SECONDS", "900"))
AI_JOB_IMAGE = get_env_var("AI_JOB_IMAGE", "")
AI_JOB_IMAGE_PULL_POLICY = get_env_var("AI_JOB_IMAGE_PULL_POLICY", "IfNotPresent")
AI_JOB_NAMESPACE = get_env_var("AI_JOB_NAMESPACE", "")
AI_JOB_CPU_REQUEST = get_env_var("AI_JOB_CPU_REQUEST", "250m")
AI_JOB_CPU_LIMIT = get_env_var("AI_JOB_CPU_LIMIT", "1000m")
AI_JOB_MEMORY_REQUEST = get_env_var("AI_JOB_MEMORY_REQUEST", "512Mi")
AI_JOB_MEMORY_LIMIT = get_env_var("AI_JOB_MEMORY_LIMIT", "2Gi")
AI_JOB_EPHEMERAL_STORAGE_REQUEST = get_env_var("AI_JOB_EPHEMERAL_STORAGE_REQUEST", "512Mi")
AI_JOB_EPHEMERAL_STORAGE_LIMIT = get_env_var("AI_JOB_EPHEMERAL_STORAGE_LIMIT", "2Gi")
AI_JOB_NODE_MAX_OLD_SPACE_MB = int(get_env_var("AI_JOB_NODE_MAX_OLD_SPACE_MB", "1280"))
AI_JOB_RUNTIME_CLASS = get_env_var("AI_JOB_RUNTIME_CLASS", "")
AI_LLM_PROXY_ENABLED = get_env_var("AI_LLM_PROXY_ENABLED", "false").lower() == "true"
AI_LLM_PROXY_URL = get_env_var("AI_LLM_PROXY_URL", "")
AI_IGNORE_UNFIXED = get_env_var("AI_IGNORE_UNFIXED", "true").lower() == "true"
AI_OPENCODE_CONFIGMAP = get_env_var("AI_OPENCODE_CONFIGMAP", "opencode-config")
AI_PROVIDER_SECRET = get_env_var("AI_PROVIDER_SECRET", "ai-provider-secrets")
AI_TRIVY_PVC_NAME = get_env_var("AI_TRIVY_PVC_NAME", "dependency-check-nvd-cache")

# ── MongoDB ───────────────────────────────────────────────────────────────────
# Optional: e.g., mongodb://host:27017
MONGO_URI = get_env_var("MONGO_URI")
MONGO_DB = get_env_var("MONGO_DB", "dependency_check")
MONGO_COLLECTION = get_env_var("MONGO_COLLECTION", "scan_results")
MONGO_LOGS_COLLECTION = get_env_var("MONGO_LOGS_COLLECTION", "execution_logs")
AI_REMEDIATION_COLLECTION = get_env_var("AI_REMEDIATION_COLLECTION", "ai_remediations")
MONGO_REPO_SETTINGS_COLLECTION = get_env_var("MONGO_REPO_SETTINGS_COLLECTION", "repo_settings")
MONGO_GLOBAL_SETTINGS_COLLECTION = get_env_var("MONGO_GLOBAL_SETTINGS_COLLECTION", "global_settings")

# ── Severity weighting for comparison ─────────────────────────────────────────
SEVERITY_WEIGHTS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
    "UNSPECIFIED": 0
}
