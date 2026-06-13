## ADDED Requirements

### Requirement: Scan data visualization with time series chart
The system SHALL display vulnerability trends over time using an interactive time series chart showing daily vulnerability counts by severity level.

#### Scenario: Time series chart displays 30-day trend
- **WHEN** the user views the dashboard Trends section
- **THEN** an interactive chart displays daily counts for CRITICAL, HIGH, MEDIUM, and LOW severity vulnerabilities over the last 30 days

#### Scenario: Chart supports date range selection
- **WHEN** a user selects a custom date range in the dashboard
- **THEN** the chart updates to display data for only the selected date range

#### Scenario: Hovering over chart shows detailed tooltip
- **WHEN** a user hovers over a data point on the chart
- **THEN** a tooltip appears showing the exact count for each severity level on that date

### Requirement: Vulnerability severity distribution pie/donut chart
The system SHALL display the proportion of vulnerabilities by severity level using an interactive pie or donut chart.

#### Scenario: Pie chart shows current severity distribution
- **WHEN** the user views the dashboard Summary section
- **THEN** a pie chart displays the count and percentage for CRITICAL, HIGH, MEDIUM, and LOW severity vulnerabilities

#### Scenario: Clicking chart segment filters the vulnerability list
- **WHEN** a user clicks on a pie chart segment (e.g., "CRITICAL")
- **THEN** the vulnerability list below updates to show only vulnerabilities of that severity

#### Scenario: Pie chart reflects applied filters
- **WHEN** a user applies filters (e.g., by date or repository)
- **THEN** the pie chart updates to show the severity distribution for only the filtered vulnerabilities

### Requirement: Scan list table with sorting and pagination
The system SHALL display scans in a sortable, paginated table with columns for timestamp, repository, scan duration, and vulnerability counts.

#### Scenario: Scan table displays recent scans
- **WHEN** the user navigates to the Scans section
- **THEN** a table displays up to 20 recent scans with columns: timestamp, repository name, duration (seconds), total vulnerabilities, critical count

#### Scenario: Table supports sorting by column headers
- **WHEN** a user clicks on a table column header (e.g., "Timestamp")
- **THEN** the table re-sorts by that column in ascending order; clicking again reverses the sort

#### Scenario: Table pagination loads next/previous page
- **WHEN** a user clicks the next page button at the bottom of the table
- **THEN** the table loads and displays the next 20 scans without page reload

#### Scenario: Scan row expansion shows vulnerability details
- **WHEN** a user clicks on a scan row
- **THEN** the row expands to show a detailed view of vulnerabilities in that scan

### Requirement: Vulnerability filter panel and search
The system SHALL provide a sidebar filter panel with options to filter vulnerabilities by severity, status, date range, and repository with real-time results.

#### Scenario: Filter by severity level
- **WHEN** a user checks "CRITICAL" in the severity filter panel
- **THEN** the vulnerability list updates to show only CRITICAL vulnerabilities (real-time, no button click needed)

#### Scenario: Filter by remediation status
- **WHEN** a user selects "Pending" from the status dropdown
- **THEN** the vulnerability list shows only vulnerabilities with pending remediation status

#### Scenario: Search vulnerabilities by CVE ID or component name
- **WHEN** a user types in the search box (e.g., "CVE-2024-1234")
- **THEN** the vulnerability list filters in real-time to show matching CVEs and affected components

#### Scenario: Combined filters work together
- **WHEN** a user selects "HIGH" severity AND "Pending" status AND enters a repository name
- **THEN** the vulnerability list shows only vulnerabilities matching ALL filter criteria

### Requirement: Remediation dashboard section
The system SHALL display remediation status, pending actions, and progress metrics in a dedicated dashboard section.

#### Scenario: Remediation status summary displays progress
- **WHEN** the user views the Remediation section
- **THEN** it shows: total vulnerabilities detected, resolved count, pending count, and remediation rate percentage

#### Scenario: Remediation history timeline shows actions
- **WHEN** a user selects a vulnerability
- **THEN** a timeline displays when it was detected, when remediation started, and when it was resolved

#### Scenario: Pending remediation actions are prioritized
- **WHEN** the user views pending actions
- **THEN** they are sorted by severity (CRITICAL first) and then by detection date (oldest first)

### Requirement: Dashboard export and reporting features
The system SHALL provide options to export scan data and remediation reports in multiple formats (CSV, PDF).

#### Scenario: Export scan list as CSV
- **WHEN** a user clicks "Export Scans" and selects CSV format
- **THEN** a CSV file downloads containing all scans matching current filters with columns: timestamp, repository, duration, vulnerability counts

#### Scenario: Export vulnerability report as PDF
- **WHEN** a user clicks "Export Report" and selects PDF format
- **THEN** a PDF file downloads with a formatted report including charts, tables, and summary statistics

#### Scenario: Export includes applied filters in filename
- **WHEN** a user exports data with active filters (e.g., severity=HIGH, date range)
- **THEN** the exported filename includes a reference to the applied filters (e.g., `vulnerabilities_HIGH_2026-05-01_to_2026-06-30.csv`)

### Requirement: Dashboard accessibility and internationalization
The system SHALL be accessible to users with disabilities and support multiple languages through a translation system.

#### Scenario: Dashboard supports keyboard-only navigation
- **WHEN** a user navigates the dashboard with Tab, Enter, and arrow keys
- **THEN** all interactive elements are reachable and actions are executable without a mouse

#### Scenario: Dashboard text includes alt text for images
- **WHEN** a screen reader is used on the dashboard
- **THEN** all charts, icons, and images have descriptive alt text explaining their purpose

#### Scenario: Language selection changes interface language
- **WHEN** a user selects a language from the language selector (e.g., Spanish)
- **THEN** all dashboard text, labels, and messages update to the selected language
