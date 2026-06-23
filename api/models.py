from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field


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
