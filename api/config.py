import os
from pathlib import Path
from typing import List

from dotenv import load_dotenv

# Load .env from project root (parent of api/)
load_dotenv(Path(__file__).resolve().parent.parent / ".env")


class Settings:
    """API configuration from environment variables."""
    
    # API Server
    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("API_PORT", "8000"))
    
    # MongoDB
    MONGODB_URI: str = (
        os.getenv("MONGODB_URI")
        or os.getenv("MONGO_URI")
        or "mongodb://localhost:27017/dependency_check"
    )
    MONGODB_DB_NAME: str = (
        os.getenv("MONGODB_DB_NAME")
        or os.getenv("MONGO_DB")
        or "dependency_check"
    )

    # GitHub discovery & repo operations
    GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "")
    GITHUB_USER: str = os.getenv("GITHUB_USER", "")
    GITHUB_ORG: str = os.getenv("GITHUB_ORG", "")
    GITHUB_REPOS: str = os.getenv("GITHUB_REPOS", "")
    SKIP_ARCHIVED_REPOS: bool = os.getenv("SKIP_ARCHIVED_REPOS", "true").lower() == "true"
    SKIP_FORKED_REPOS: bool = os.getenv("SKIP_FORKED_REPOS", "true").lower() == "true"
    HTTP_TIMEOUT_SECONDS: int = int(os.getenv("HTTP_TIMEOUT_SECONDS", "30"))

    # Kubernetes / Manual scan execution
    K8S_NAMESPACE: str = os.getenv("K8S_NAMESPACE", os.getenv("AI_JOB_NAMESPACE", ""))
    SCANNER_CRONJOB_NAME: str = os.getenv("SCANNER_CRONJOB_NAME", "dependency-scanner")
    SCANNER_JOB_IMAGE: str = os.getenv("SCANNER_JOB_IMAGE", "")
    SCAN_EXECUTION_MODE: str = os.getenv("SCAN_EXECUTION_MODE", "auto").lower()
    OPENCODE_CONFIG_PATH: str = os.getenv("OPENCODE_CONFIG_PATH", "/etc/opencode/opencode.json")

    # Default AI / Scanner settings (mirrors dependency-check-config)
    AI_REMEDIATION_ENABLED: bool = os.getenv("AI_REMEDIATION_ENABLED", "false").lower() == "true"
    AI_MODEL: str = os.getenv("AI_MODEL", "")
    AI_FALLBACK_MODEL: str = os.getenv("AI_FALLBACK_MODEL", "")
    AI_MAX_TOKENS: int = int(os.getenv("AI_MAX_TOKENS", "500000"))
    AI_MAX_RETRIES: int = int(os.getenv("AI_MAX_RETRIES", "3"))
    AI_JOB_TIMEOUT_SECONDS: int = int(os.getenv("AI_JOB_TIMEOUT_SECONDS", "900"))
    AI_JOB_MEMORY_LIMIT: str = os.getenv("AI_JOB_MEMORY_LIMIT", "2Gi")
    AI_JOB_NODE_MAX_OLD_SPACE_MB: int = int(os.getenv("AI_JOB_NODE_MAX_OLD_SPACE_MB", "1280"))
    AI_IGNORE_UNFIXED: bool = os.getenv("AI_IGNORE_UNFIXED", "true").lower() == "true"
    FIX_BREAKING_CHANGES: bool = os.getenv("FIX_BREAKING_CHANGES", "false").lower() == "true"
    SEVERITY_THRESHOLD: str = os.getenv("SEVERITY_THRESHOLD", "HIGH").upper()
    
    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    
    # CORS
    CORS_ORIGINS: List[str] = (
        os.getenv("API_CORS_ORIGINS", "*").split(",")
        if os.getenv("API_CORS_ORIGINS")
        else ["*"]
    )
    
    # MongoDB Connection Pool
    MONGODB_POOL_SIZE: int = int(os.getenv("MONGODB_POOL_SIZE", "50"))
    MONGODB_MAX_POOL_SIZE: int = int(os.getenv("MONGODB_MAX_POOL_SIZE", "100"))
    
    # Request Timeout
    REQUEST_TIMEOUT_SECONDS: int = int(os.getenv("REQUEST_TIMEOUT_SECONDS", "10"))
    
    # Slow request threshold (ms)
    SLOW_REQUEST_THRESHOLD_MS: int = int(os.getenv("SLOW_REQUEST_THRESHOLD_MS", "5000"))


settings = Settings()
