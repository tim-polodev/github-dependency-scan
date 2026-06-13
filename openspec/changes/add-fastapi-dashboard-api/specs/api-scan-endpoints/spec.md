## ADDED Requirements

### Requirement: Retrieve scan metadata endpoint
The system SHALL provide an endpoint to fetch metadata about recent scans including timestamp, repository, scan duration, and vulnerability summary counts.

#### Scenario: List recent scans with pagination
- **WHEN** GET `/api/v1/scans?limit=20&offset=0` is called
- **THEN** the API returns HTTP 200 with a JSON array containing up to 20 scan documents, sorted by scan timestamp descending

#### Scenario: Filter scans by date range
- **WHEN** GET `/api/v1/scans?start_date=2026-01-01&end_date=2026-06-30` is called
- **THEN** the API returns HTTP 200 with only scans occurring within the specified date range

#### Scenario: Retrieve single scan details
- **WHEN** GET `/api/v1/scans/{scan_id}` is called with a valid scan ID
- **THEN** the API returns HTTP 200 with the complete scan document including all vulnerabilities and remediation metadata

#### Scenario: Nonexistent scan returns 404
- **WHEN** GET `/api/v1/scans/{scan_id}` is called with an invalid scan ID
- **THEN** the API returns HTTP 404 with error message

### Requirement: Retrieve vulnerabilities by severity filter
The system SHALL provide an endpoint to filter vulnerability data by severity level (CRITICAL, HIGH, MEDIUM, LOW) for risk-based prioritization.

#### Scenario: Query vulnerabilities by severity
- **WHEN** GET `/api/v1/vulnerabilities?severity=CRITICAL` is called
- **THEN** the API returns HTTP 200 with all vulnerabilities matching the specified severity level

#### Scenario: Query vulnerabilities across multiple severity levels
- **WHEN** GET `/api/v1/vulnerabilities?severity=CRITICAL,HIGH` is called
- **THEN** the API returns HTTP 200 with vulnerabilities matching any of the specified severity levels

#### Scenario: Query returns aggregated count by severity
- **WHEN** GET `/api/v1/vulnerabilities/summary` is called
- **THEN** the API returns HTTP 200 with JSON: `{"total": N, "critical": X, "high": Y, "medium": Z, "low": W}`

### Requirement: Retrieve remediation status endpoint
The system SHALL provide an endpoint to check which vulnerabilities have been remediated and their status (pending, in_progress, resolved).

#### Scenario: Get remediation status for a repository
- **WHEN** GET `/api/v1/remediation/status?repo={repo_name}` is called
- **THEN** the API returns HTTP 200 with remediation status including pending count, in_progress count, and resolved count

#### Scenario: Query remediation history for a vulnerability
- **WHEN** GET `/api/v1/remediation/{vulnerability_id}/history` is called
- **THEN** the API returns HTTP 200 with a timeline of remediation actions (when detected, when fixed, by whom if tracked)

### Requirement: Scan statistics endpoint
The system SHALL provide aggregated statistics about scan trends, vulnerability distribution, and remediation rates.

#### Scenario: Get 30-day vulnerability trend
- **WHEN** GET `/api/v1/statistics/trends?days=30` is called
- **THEN** the API returns HTTP 200 with daily counts: `[{"date": "2026-05-01", "critical": 5, "high": 12}, ...]`

#### Scenario: Get repository vulnerability breakdown
- **WHEN** GET `/api/v1/statistics/by_repo` is called
- **THEN** the API returns HTTP 200 with per-repository vulnerability counts by severity

#### Scenario: Get remediation rate statistics
- **WHEN** GET `/api/v1/statistics/remediation_rate` is called
- **THEN** the API returns HTTP 200 with JSON: `{"total_detected": N, "total_resolved": M, "remediation_rate_percent": P, "avg_time_to_fix_days": D}`

### Requirement: CORS and request validation
The system SHALL enable CORS for dashboard frontend requests and validate all incoming parameters.

#### Scenario: CORS headers are set correctly
- **WHEN** an OPTIONS request is sent to any API endpoint
- **THEN** the API returns HTTP 200 with CORS headers: `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`

#### Scenario: Invalid query parameters are rejected
- **WHEN** GET `/api/v1/scans?limit=invalid` is called
- **THEN** the API returns HTTP 400 with error message indicating invalid parameter type

### Requirement: API versioning
The system SHALL support API versioning at the URL path level (e.g., `/api/v1/`) to enable backward compatibility during updates.

#### Scenario: Current version endpoints respond normally
- **WHEN** GET `/api/v1/scans` is called
- **THEN** the API returns HTTP 200 with scan data in current schema format

#### Scenario: Deprecated version indicates upgrade path
- **WHEN** GET `/api/v0/scans` is called (if v0 exists)
- **THEN** the API returns HTTP 301 Moved Permanently redirecting to `/api/v1/scans`
