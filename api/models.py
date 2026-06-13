from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, Field


class ScanMetadata(BaseModel):
    """Scan metadata response model."""
    scan_id: str = Field(..., alias="_id")
    timestamp: datetime
    repository: str
    duration_seconds: int
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    
    class Config:
        populate_by_name = True


class VulnerabilityItem(BaseModel):
    """Vulnerability response model."""
    vulnerability_id: str = Field(..., alias="_id")
    cve_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    component: str
    description: str
    remediation_status: str = "pending"
    detected_at: datetime
    resolved_at: Optional[datetime] = None
    
    class Config:
        populate_by_name = True


class VulnerabilitySummary(BaseModel):
    """Aggregated vulnerability counts."""
    total: int
    critical: int
    high: int
    medium: int
    low: int


class RemediationStatus(BaseModel):
    """Remediation status summary."""
    total_detected: int
    total_resolved: int
    pending: int
    in_progress: int
    remediation_rate_percent: float
    avg_time_to_fix_days: Optional[float] = None


class TrendPoint(BaseModel):
    """Single data point for trend data."""
    date: str
    critical: int
    high: int
    medium: int
    low: int
    total: int


class RepositoryStats(BaseModel):
    """Per-repository vulnerability statistics."""
    repository: str
    total_vulnerabilities: int
    critical: int
    high: int
    medium: int
    low: int


class HealthStatus(BaseModel):
    """API health check response."""
    status: str  # healthy, degraded
    mongodb: str  # connected, disconnected
    timestamp: str


# Query parameter models
class ScanQueryParams(BaseModel):
    """Query parameters for scan list endpoint."""
    limit: int = Field(20, ge=1, le=100)
    offset: int = Field(0, ge=0)
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    repository: Optional[str] = None


class VulnerabilityQueryParams(BaseModel):
    """Query parameters for vulnerability list endpoint."""
    severity: Optional[str] = None  # CRITICAL, HIGH, MEDIUM, LOW (comma-separated)
    limit: int = Field(50, ge=1, le=500)
    offset: int = Field(0, ge=0)
    search: Optional[str] = None  # CVE ID or component name
    status: Optional[str] = None  # pending, in_progress, resolved


class StatisticsQueryParams(BaseModel):
    """Query parameters for statistics endpoints."""
    days: int = Field(30, ge=1, le=365)
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
