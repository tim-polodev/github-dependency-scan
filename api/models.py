import re
from datetime import datetime
from typing import Optional, List, Literal
from pydantic import BaseModel, Field, field_validator

_MEMORY_QTY_RE = re.compile(r"^[0-9]+(Mi|Gi|M|G)$")


class Finding(BaseModel):
    """A single vulnerability finding from a scan."""
    cve: str = ""
    dependency: str = ""
    severity: str = ""  # CRITICAL, HIGH, MEDIUM, LOW
    cvssv3_score: float = 0.0
    description: str = ""


class SeverityBreakdown(BaseModel):
    """Severity counts within a scan."""
    CRITICAL: int = 0
    HIGH: int = 0
    MEDIUM: int = 0
    LOW: int = 0
    INFO: int = 0
    UNSPECIFIED: int = 0


class ScanMetadata(BaseModel):
    """Scan result metadata."""
    scan_id: str = Field(..., alias="_id")
    repo_name: str
    timestamp: Optional[datetime] = None
    total_vulnerabilities: int = 0
    severity_breakdown: Optional[SeverityBreakdown] = None
    findings_count: int = 0

    class Config:
        populate_by_name = True


class VulnerabilityItem(BaseModel):
    """Flattened vulnerability from scan findings."""
    vulnerability_id: str
    cve: str
    dependency: str
    severity: str
    cvssv3_score: float = 0.0
    description: str = ""
    repo_name: str = ""
    detected_at: Optional[datetime] = None


class VulnerabilitySummary(BaseModel):
    """Aggregated vulnerability counts across all scans."""
    total: int
    critical: int
    high: int
    medium: int
    low: int


class TrendPoint(BaseModel):
    """Daily vulnerability trend data point."""
    date: str
    critical: int
    high: int
    medium: int
    low: int
    total: int


class RepoStats(BaseModel):
    """Per-repository vulnerability statistics."""
    repository: str
    scan_count: int
    total_vulnerabilities: int
    critical: int
    high: int
    medium: int
    low: int


class HealthStatus(BaseModel):
    """API health check response."""
    status: str
    mongodb: str
    timestamp: str


class AISettingsOverride(BaseModel):
    """Per-repo or global AI/scanner settings. None means inherit from parent/env."""
    ai_remediation_enabled: Optional[bool] = None
    ai_model: Optional[str] = Field(None, max_length=200)
    ai_fallback_model: Optional[str] = Field(None, max_length=200)
    ai_max_tokens: Optional[int] = Field(None, ge=1000, le=10_000_000)
    ai_max_retries: Optional[int] = Field(None, ge=1, le=10)
    ai_job_timeout_seconds: Optional[int] = Field(None, ge=120, le=7200)
    ai_job_memory_limit: Optional[str] = Field(None, max_length=16)
    ai_job_node_max_old_space_mb: Optional[int] = Field(None, ge=256, le=32768)
    ai_ignore_unfixed: Optional[bool] = None
    fix_breaking_changes: Optional[bool] = None
    severity_threshold: Optional[Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]] = None

    @field_validator("ai_job_memory_limit")
    @classmethod
    def validate_memory_limit(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        val = v.strip()
        if not _MEMORY_QTY_RE.match(val):
            raise ValueError("Memory limit must match format like '512Mi', '2Gi', '4096Mi'.")
        return val

    @field_validator("ai_model", "ai_fallback_model")
    @classmethod
    def strip_model(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        val = v.strip()
        return val or None


class SyncReposRequest(BaseModel):
    """Optional GitHub discovery overrides when syncing repositories."""
    github_user: Optional[str] = Field(None, max_length=100)
    github_org: Optional[str] = Field(None, max_length=100)
    github_repos: Optional[str] = Field(None, max_length=4000)
    skip_archived_repos: Optional[bool] = None
    skip_forked_repos: Optional[bool] = None


class RepoSettingsUpdate(BaseModel):
    """Payload to update per-repo AI agent settings (and optional AGENTS.md)."""
    ai_settings: AISettingsOverride
    agents_md: Optional[str] = Field(None, max_length=65536)


class AgentsMdUpdate(BaseModel):
    """Payload to save centralized AGENTS.md content in MongoDB."""
    content: str = Field(..., max_length=65536)


class AgentsMdPushRequest(BaseModel):
    """Payload to push AGENTS.md to GitHub (direct commit or PR)."""
    content: Optional[str] = Field(None, max_length=65536)
    branch: Optional[str] = Field(None, max_length=200)
    commit_message: Optional[str] = Field(None, max_length=300)
    create_pr: bool = False


class ManualScanRequest(BaseModel):
    """Payload to trigger a single-repo manual scan."""
    run_remediation: bool = True


class ManualPrRequest(BaseModel):
    """Payload to trigger manual PR creation via 2-Tier remediation."""
    confirm_duplicate: bool = False


class BatchScanRequest(BaseModel):
    """Payload to trigger cluster-aware parallel batch scanning across multiple repositories."""
    repos: Optional[List[str]] = None
    scan_all: bool = False
    run_remediation: bool = True
    max_parallel: Optional[int] = Field(None, ge=1, le=50)
