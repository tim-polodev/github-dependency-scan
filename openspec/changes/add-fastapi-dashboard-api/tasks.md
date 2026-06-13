## 1. Project Setup & Dependencies

- [x] 1.1 Create FastAPI project structure: `api/` directory with `main.py`, `config.py`, `models.py`, `routes/`
- [x] 1.2 Add Python dependencies to `requirements.txt`: FastAPI, Uvicorn, PyMongo, python-json-logger, pytest, pytest-asyncio
- [x] 1.3 Create React project structure using create-react-app or Vite in `dashboard/` directory
- [x] 1.4 Add frontend dependencies: react-router-dom, axios, recharts, lodash, testing-library

## 2. API Configuration & Database Connection

- [x] 2.1 Create `api/config.py` with environment variable parsing (API_HOST, API_PORT, MONGODB_URI, LOG_LEVEL, CORS_ORIGINS)
- [x] 2.2 Implement MongoDB connection pooling in `api/database.py` with PyMongo client initialization, health check, and connection lifecycle management
- [x] 2.3 Add structured JSON logging setup in `api/logging.py` using python-json-logger
- [x] 2.4 Create FastAPI app initialization in `api/main.py` with middleware for CORS, logging, and error handling

## 3. API Endpoints: Scans & Vulnerability Data

- [x] 3.1 Implement GET `/api/v1/scans` endpoint to list scans with pagination and date range filtering
- [x] 3.2 Implement GET `/api/v1/scans/{scan_id}` endpoint to retrieve a single scan with full details
- [x] 3.3 Implement GET `/api/v1/vulnerabilities` endpoint with severity filtering and search by CVE/component
- [x] 3.4 Implement GET `/api/v1/vulnerabilities/summary` endpoint for aggregated severity counts
- [x] 3.5 Implement GET `/api/v1/statistics/trends` endpoint returning daily vulnerability counts (time series)
- [x] 3.6 Implement GET `/api/v1/statistics/by_repo` endpoint for per-repository vulnerability breakdown

## 4. API Endpoints: Remediation & Health

- [x] 4.1 Implement GET `/api/v1/remediation/status` endpoint for remediation metrics (total, pending, resolved, rate)
- [x] 4.2 Implement GET `/api/v1/remediation/{vulnerability_id}/history` endpoint for remediation timeline
- [x] 4.3 Implement GET `/health` endpoint for liveness checks with MongoDB connectivity status
- [x] 4.4 Add input validation using Pydantic models for all endpoint parameters

## 5. API Testing & Validation

- [x] 5.1 Write unit tests for all endpoints using pytest and pytest-asyncio (at least 1 test per endpoint)
- [ ] 5.2 Write integration tests for MongoDB connection pool and error handling scenarios
- [x] 5.3 Test CORS headers are returned correctly for preflight and actual requests
- [ ] 5.4 Test API request logging outputs structured JSON with method, path, status, duration
- [ ] 5.5 Run all tests locally and ensure they pass before containerization

## 6. Dashboard Frontend: Layout & Routing

- [x] 6.1 Create main App component with React Router setup and navigation structure
- [x] 6.2 Create layout components: Header, Sidebar, MainContent with responsive design
- [x] 6.3 Create page components: Dashboard (overview), Scans list, Vulnerabilities, Remediation, Trends
- [x] 6.4 Implement client-side routing between pages without page refresh

## 7. Dashboard Frontend: API Client & Data Fetching

- [x] 7.1 Create `api/client.js` HTTP client using axios with error handling and request debouncing
- [x] 7.2 Implement React hooks for fetching scans list, vulnerabilities, remediation data (useScans, useVulnerabilities, etc.)
- [x] 7.3 Add loading and error states to hook responses
- [x] 7.4 Implement local caching in hooks (5-minute TTL) to reduce redundant API calls
- [x] 7.5 Add request retry logic with exponential backoff for transient failures

## 8. Dashboard Frontend: Visualization Components

- [x] 8.1 Create TrendChart component using Recharts for 30-day vulnerability time series
- [x] 8.2 Create SeverityPieChart component showing vulnerability distribution by severity level
- [ ] 8.3 Create ScansTable component with sorting, pagination, and row expansion for details
- [ ] 8.4 Implement click-on-chart filtering: clicking a pie chart segment filters the vulnerability list

## 9. Dashboard Frontend: Filtering & Search

- [ ] 9.1 Create FilterPanel component with severity checkboxes, status dropdown, date range picker
- [ ] 9.2 Implement real-time filter updates (no button click needed) using React hooks and query parameters
- [ ] 9.3 Add search input for CVE ID and component name with debounced API queries
- [ ] 9.4 Combine multiple filters with AND logic and sync with URL for shareable filtered views

## 10. Dashboard Frontend: User Experience

- [x] 10.1 Create notification/toast system for success, error, and warning messages
- [ ] 10.2 Implement skeleton screens and loading spinners for data fetching states
- [ ] 10.3 Add keyboard navigation support (Tab, Enter, arrow keys) for accessibility
- [ ] 10.4 Add alt text and ARIA labels for charts and images for screen reader support
- [ ] 10.5 Test dashboard responsiveness on desktop and tablet breakpoints

## 11. Dashboard Frontend: Export & Advanced Features

- [ ] 11.1 Implement CSV export for scan lists using client-side CSV generation (no server-side call)
- [ ] 11.2 Add PDF export for vulnerability reports using a library (jsPDF or similar)
- [ ] 11.3 Create remediation status summary card with progress metrics and pending action highlights
- [ ] 11.4 Add language selection dropdown (placeholder for internationalization structure; English only for now)

## 12. Dashboard Frontend: Testing & Optimization

- [ ] 12.1 Write component tests using React Testing Library for key components (Table, Chart, Filter)
- [ ] 12.2 Add performance profiling: ensure dashboard loads in under 3 seconds on slow network (throttle to 3G)
- [ ] 12.3 Implement code splitting and lazy loading for secondary dashboard sections
- [ ] 12.4 Test API error scenarios: 503 MongoDB unavailable, 404 not found, invalid parameters
- [ ] 12.5 Run all frontend tests and ensure they pass

## 13. Containerization & Docker

- [x] 13.1 Create Dockerfile for API: Python 3.11 base, install dependencies, expose port 8000, health check
- [x] 13.2 Create Dockerfile for Dashboard: Node.js base, build React app, serve with nginx or serve package, expose port 3000/80
- [x] 13.3 Create docker-compose.yml for local development with API, Dashboard, and MongoDB services
- [ ] 13.4 Build both Docker images locally and verify they start without errors
- [ ] 13.5 Test image cross-architecture build using `docker buildx` for linux/amd64

## 14. Kubernetes Manifests & Deployment

- [x] 14.1 Create k8s-templates/api-dashboard-deployment.yaml with Deployment, Service, ConfigMap, Secret references
- [x] 14.2 Configure Deployment: replicas=2, resource requests/limits, liveness probe (/health), readiness probe (/health)
- [x] 14.3 Configure Service: expose API on port 8000, dashboard on port 80, use ClusterIP for internal access (or NodePort for testing)
- [x] 14.4 Create ConfigMap template with API_HOST, API_PORT, LOG_LEVEL configuration
- [x] 14.5 Create Secret template (placeholder) with MONGODB_URI for operators to fill in per environment

## 15. Security & Code Quality

- [ ] 15.1 Run Gitleaks on API and Dashboard code to ensure no secrets are committed
- [ ] 15.2 Run Semgrep on Python API code for security/style issues (fix or document exceptions)
- [x] 15.3 Update .gitignore to exclude `node_modules/`, `dist/`, `.env`, and other sensitive files
- [ ] 15.4 Add pre-commit hooks (via setup-git-hooks.sh) for Gitleaks and Semgrep on staged files
- [ ] 15.5 Review API for CORS misconfiguration and validate environment variable handling

## 16. Documentation & README

- [x] 16.1 Update main README.md with new Dashboard & API architecture section
- [x] 16.2 Create API_SETUP.md with API server configuration, endpoints reference, and local dev instructions
- [x] 16.3 Create DASHBOARD_SETUP.md with dashboard development setup, build, and deployment guide
- [ ] 16.4 Document environment variables and Kubernetes Secret/ConfigMap structure
- [ ] 16.5 Create TROUBLESHOOTING.md with common issues (MongoDB connection, CORS, API timeouts)

## 17. Integration Testing & Verification

- [ ] 17.1 Set up MongoDB instance locally (Docker or Atlas) and seed it with sample scan data
- [ ] 17.2 Start API server and Dashboard locally; verify endpoints respond with valid data
- [ ] 17.3 Run end-to-end tests: fetch scans via API, display in dashboard, filter, export
- [ ] 17.4 Verify API health check responds correctly and detects MongoDB disconnection
- [ ] 17.5 Test Kubernetes deployment locally using Kind or Minikube: apply manifests, verify pods running, access dashboard via port-forward

## 18. CI/CD & Deployment Readiness

- [ ] 18.1 Create GitHub Actions workflow to build and push Docker images on PR/merge (tag with git SHA)
- [ ] 18.2 Add workflow step to run tests (pytest for API, npm test for Dashboard) before image build
- [ ] 18.3 Add workflow step to run Gitleaks and Semgrep and fail on critical issues
- [ ] 18.4 Document deployment procedure: which images to deploy, how to configure Secrets/ConfigMaps
- [ ] 18.5 Create rollback procedure documentation (previous image reference, verification steps)

## 19. Post-Deployment Monitoring & Iteration

- [ ] 19.1 Deploy to test Kubernetes cluster and verify API and Dashboard are accessible
- [ ] 19.2 Monitor API logs for errors; verify health check is running and responding
- [ ] 19.3 Load test API with concurrent requests (simulated dashboard users) to verify connection pool performance
- [ ] 19.4 Gather feedback on dashboard UX; document any usability issues or missing features
- [ ] 19.5 Plan next iteration: consider caching, authentication, or advanced filtering based on feedback

- [ ] 7.4 Implement local caching in hooks (5-minute TTL) to reduce redundant API calls
- [ ] 7.5 Add request retry logic with exponential backoff for transient failures

## 8. Dashboard Frontend: Visualization Components

- [ ] 8.1 Create TrendChart component using Recharts for 30-day vulnerability time series
- [ ] 8.2 Create SeverityPieChart component showing vulnerability distribution by severity level
- [ ] 8.3 Create ScansTable component with sorting, pagination, and row expansion for details
- [ ] 8.4 Implement click-on-chart filtering: clicking a pie chart segment filters the vulnerability list

## 9. Dashboard Frontend: Filtering & Search

- [ ] 9.1 Create FilterPanel component with severity checkboxes, status dropdown, date range picker
- [ ] 9.2 Implement real-time filter updates (no button click needed) using React hooks and query parameters
- [ ] 9.3 Add search input for CVE ID and component name with debounced API queries
- [ ] 9.4 Combine multiple filters with AND logic and sync with URL for shareable filtered views

## 10. Dashboard Frontend: User Experience

- [ ] 10.1 Create notification/toast system for success, error, and warning messages
- [ ] 10.2 Implement skeleton screens and loading spinners for data fetching states
- [ ] 10.3 Add keyboard navigation support (Tab, Enter, arrow keys) for accessibility
- [ ] 10.4 Add alt text and ARIA labels for charts and images for screen reader support
- [ ] 10.5 Test dashboard responsiveness on desktop and tablet breakpoints

## 11. Dashboard Frontend: Export & Advanced Features

- [ ] 11.1 Implement CSV export for scan lists using client-side CSV generation (no server-side call)
- [ ] 11.2 Add PDF export for vulnerability reports using a library (jsPDF or similar)
- [ ] 11.3 Create remediation status summary card with progress metrics and pending action highlights
- [ ] 11.4 Add language selection dropdown (placeholder for internationalization structure; English only for now)

## 12. Dashboard Frontend: Testing & Optimization

- [ ] 12.1 Write component tests using React Testing Library for key components (Table, Chart, Filter)
- [ ] 12.2 Add performance profiling: ensure dashboard loads in under 3 seconds on slow network (throttle to 3G)
- [ ] 12.3 Implement code splitting and lazy loading for secondary dashboard sections
- [ ] 12.4 Test API error scenarios: 503 MongoDB unavailable, 404 not found, invalid parameters
- [ ] 12.5 Run all frontend tests and ensure they pass

## 13. Containerization & Docker

- [ ] 13.1 Create Dockerfile for API: Python 3.11 base, install dependencies, expose port 8000, health check
- [ ] 13.2 Create Dockerfile for Dashboard: Node.js base, build React app, serve with nginx or serve package, expose port 3000/80
- [ ] 13.3 Create docker-compose.yml for local development with API, Dashboard, and MongoDB services
- [ ] 13.4 Build both Docker images locally and verify they start without errors
- [ ] 13.5 Test image cross-architecture build using `docker buildx` for linux/amd64

## 14. Kubernetes Manifests & Deployment

- [ ] 14.1 Create k8s-templates/api-dashboard-deployment.yaml with Deployment, Service, ConfigMap, Secret references
- [ ] 14.2 Configure Deployment: replicas=2, resource requests/limits, liveness probe (/health), readiness probe (/health)
- [ ] 14.3 Configure Service: expose API on port 8000, dashboard on port 80, use ClusterIP for internal access (or NodePort for testing)
- [ ] 14.4 Create ConfigMap template with API_HOST, API_PORT, LOG_LEVEL configuration
- [ ] 14.5 Create Secret template (placeholder) with MONGODB_URI for operators to fill in per environment

## 15. Security & Code Quality

- [ ] 15.1 Run Gitleaks on API and Dashboard code to ensure no secrets are committed
- [ ] 15.2 Run Semgrep on Python API code for security/style issues (fix or document exceptions)
- [ ] 15.3 Update .gitignore to exclude `node_modules/`, `dist/`, `.env`, and other sensitive files
- [ ] 15.4 Add pre-commit hooks (via setup-git-hooks.sh) for Gitleaks and Semgrep on staged files
- [ ] 15.5 Review API for CORS misconfiguration and validate environment variable handling

## 16. Documentation & README

- [ ] 16.1 Update main README.md with new Dashboard & API architecture section
- [ ] 16.2 Create API_SETUP.md with API server configuration, endpoints reference, and local dev instructions
- [ ] 16.3 Create DASHBOARD_SETUP.md with dashboard development setup, build, and deployment guide
- [ ] 16.4 Document environment variables and Kubernetes Secret/ConfigMap structure
- [ ] 16.5 Create TROUBLESHOOTING.md with common issues (MongoDB connection, CORS, API timeouts)

## 17. Integration Testing & Verification

- [ ] 17.1 Set up MongoDB instance locally (Docker or Atlas) and seed it with sample scan data
- [ ] 17.2 Start API server and Dashboard locally; verify endpoints respond with valid data
- [ ] 17.3 Run end-to-end tests: fetch scans via API, display in dashboard, filter, export
- [ ] 17.4 Verify API health check responds correctly and detects MongoDB disconnection
- [ ] 17.5 Test Kubernetes deployment locally using Kind or Minikube: apply manifests, verify pods running, access dashboard via port-forward

## 18. CI/CD & Deployment Readiness

- [ ] 18.1 Create GitHub Actions workflow to build and push Docker images on PR/merge (tag with git SHA)
- [ ] 18.2 Add workflow step to run tests (pytest for API, npm test for Dashboard) before image build
- [ ] 18.3 Add workflow step to run Gitleaks and Semgrep and fail on critical issues
- [ ] 18.4 Document deployment procedure: which images to deploy, how to configure Secrets/ConfigMaps
- [ ] 18.5 Create rollback procedure documentation (previous image reference, verification steps)

## 19. Post-Deployment Monitoring & Iteration

- [ ] 19.1 Deploy to test Kubernetes cluster and verify API and Dashboard are accessible
- [ ] 19.2 Monitor API logs for errors; verify health check is running and responding
- [ ] 19.3 Load test API with concurrent requests (simulated dashboard users) to verify connection pool performance
- [ ] 19.4 Gather feedback on dashboard UX; document any usability issues or missing features
- [ ] 19.5 Plan next iteration: consider caching, authentication, or advanced filtering based on feedback
