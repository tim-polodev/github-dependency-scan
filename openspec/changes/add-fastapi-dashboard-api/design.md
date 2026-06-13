## Context

The current system stores scan results in MongoDB but has no real-time visibility interface. All analysis and reporting happens offline through direct database queries or manual exports. Teams need a way to monitor vulnerability trends, see remediation progress, and access scan data through a user-friendly interface without direct database access.

The existing scanner is a Python-based CronJob that stores results in MongoDB's `dependency_check` database, `scan_results` collection. The dashboard will run as a separate Kubernetes Deployment, reading from MongoDB without modifying the scanner's behavior.

## Goals / Non-Goals

**Goals:**
- Provide a standalone FastAPI-based REST API that serves scan and vulnerability data from MongoDB
- Build an interactive web dashboard (React or Vue.js) that visualizes vulnerability trends, remediation status, and scan history
- Deploy API and dashboard as independent Kubernetes services, scalable and resilient
- Enable read-only access to MongoDB for the API (no writes to database from dashboard tier)
- Implement health checks and logging for operational visibility
- Support filtering, pagination, and aggregations over scan data without performance degradation

**Non-Goals:**
- Modifying the existing scanner codebase or MongoDB schema
- Implementing authentication/RBAC in this phase (can be added in a follow-up)
- Real-time push notifications (uses REST polling only)
- Caching layers or CDN optimizations (performance tuning deferred)
- Multi-tenancy or data isolation (assumes single deployment per organization)

## Decisions

### 1. **API Framework: FastAPI (Python)**
**Decision:** Use FastAPI for the backend API.
**Rationale:** FastAPI offers native async/await support, auto-generated OpenAPI documentation, fast startup, and aligns with the project's Python ecosystem. Matches the existing Python scanner infrastructure.
**Alternatives Considered:**
- Flask: Simpler but lacks native async and auto-docs
- Node.js/Express: Would require new language runtime; Python is already available
- Go: Could be faster but adds a new language to maintain
**Implementation:** FastAPI with Uvicorn ASGI server, async route handlers for I/O-bound MongoDB queries.

### 2. **Database Access: PyMongo with Connection Pooling**
**Decision:** Use PyMongo client with built-in connection pooling to MongoDB.
**Rationale:** PyMongo is the official MongoDB Python driver with excellent connection pooling, automatic retry, and Kubernetes-friendly DNS resolution. Matches how the scanner already writes to MongoDB.
**Alternatives Considered:**
- Motor (async MongoDB driver): Unnecessary complexity; PyMongo's threading model works well for FastAPI
- MongoEngine (ORM): Over-engineered for read-only queries
**Implementation:** Single MongoClient instance per FastAPI app, initialized at startup, shared across async tasks via dependency injection.

### 3. **Frontend Framework: React**
**Decision:** Use React for the dashboard web UI.
**Rationale:** React ecosystem has strong charting libraries (Recharts), is widely used, and scales well for interactive dashboards. Supports the performance requirements (lazy loading, code splitting).
**Alternatives Considered:**
- Vue.js: Lighter weight but smaller ecosystem for dashboards
- Angular: Over-engineered for a single dashboard
**Implementation:** Create-react-app or Vite for build tooling; Recharts for charts; React Router for navigation.

### 4. **Deployment: Separate Kubernetes Deployment + Service**
**Decision:** Deploy API and dashboard as a unified Deployment (containerized together or separately) with a Kubernetes Service.
**Rationale:** Decouples the dashboard tier from the scanner, allows independent scaling, uses existing Kubernetes infrastructure, and keeps deployment pattern consistent.
**Alternatives Considered:**
- Single container with API + frontend: Simpler but less flexible
- Separate services: API in one Deployment, dashboard in another (nginx/CDN) — consider for later if scalability demands it
**Implementation:**
- API server runs in container on port 8000 (FastAPI/Uvicorn)
- Dashboard served from the same container or a separate nginx sidecar on port 3000 or 80
- Kubernetes Deployment with resource limits, liveness/readiness probes
- Service exposes both API and dashboard ports

### 5. **API Structure: RESTful with Versioning**
**Decision:** REST API at `/api/v1/` with resource-based endpoints for scans, vulnerabilities, remediation, and statistics.
**Rationale:** REST is stateless, easy to cache, integrates well with dashboards, and enables future CLI or automation tooling.
**Alternatives Considered:**
- GraphQL: Over-engineering for this use case; REST queries are simple enough
**Implementation:**
- `/api/v1/scans` — list/fetch scans
- `/api/v1/vulnerabilities` — query vulnerabilities with filters
- `/api/v1/remediation` — remediation status and history
- `/api/v1/statistics` — aggregated trends and metrics
- `/health` — liveness check

### 6. **Data Aggregations: Computed at Query Time**
**Decision:** Dashboard queries request aggregations (e.g., severity counts, trends) and MongoDB computes them using aggregation pipelines.
**Rationale:** MongoDB's aggregation framework is efficient; avoids cache invalidation complexity. Scans occur daily, so real-time computation is acceptable.
**Alternatives Considered:**
- Pre-computed rollups in a separate collection: Adds complexity; not needed for daily scan frequency
- In-memory caching: Overkill; MongoDB aggregations are fast enough
**Implementation:** FastAPI routes use `pymongo.collection.Collection.aggregate()` for complex queries; MongoDB's `$group`, `$match`, `$sort` operators.

### 7. **Configuration: Environment Variables**
**Decision:** Configure API via environment variables for host, port, MongoDB connection, and CORS origins.
**Rationale:** Matches the scanner's configuration pattern; Kubernetes-friendly (ConfigMaps/Secrets); enables multi-environment deployments.
**Implementation:**
- `API_HOST` (default: `0.0.0.0`)
- `API_PORT` (default: `8000`)
- `MONGODB_URI` or `MONGODB_HOST`, `MONGODB_PORT`, `MONGODB_USER`, `MONGODB_PASSWORD`
- `API_CORS_ORIGINS` (default: `*` for development, restrict in production)
- `LOG_LEVEL` (default: `INFO`)

### 8. **Logging and Observability: Structured Logging**
**Decision:** Use structured JSON logging (via `python-json-logger` or similar) for API request/response logs, errors, and MongoDB events.
**Rationale:** Enables log aggregation in Kubernetes/observability stacks (ELK, Datadog); integrates with existing monitoring infrastructure.
**Implementation:** Middleware logs all requests (method, path, status, duration); MongoDB driver logs connection events; errors logged at ERROR level with stack traces.

## Risks / Trade-offs

**[Risk] MongoDB Connection Exhaustion**
- **Issue:** If API receives many concurrent requests, connection pool might be exhausted.
- **Mitigation:** Set connection pool size in PyMongo (default 50, suitable for typical dashboards). Monitor MongoDB connection count; alert if >80% of pool in use. Use async handlers to avoid blocking threads.

**[Risk] Slow Aggregation Queries on Large Datasets**
- **Issue:** If MongoDB stores years of scan data, queries for trends or statistics might slow down.
- **Mitigation:** Create MongoDB indexes on `timestamp`, `severity`, `repo_name`. Implement query timeouts (10s default). Dashboard allows narrowing date ranges to reduce dataset size.

**[Risk] Frontend Performance with Large Vulnerability Lists**
- **Issue:** Rendering 10,000+ vulnerabilities in a table might cause browser lag.
- **Mitigation:** Implement pagination (20 items per page), virtualization, and lazy loading. Use React.memo for chart components.

**[Risk] Data Inconsistency Between Scans and Remediation**
- **Issue:** If remediation metadata is stored separately from scan results, they might drift.
- **Mitigation:** In this phase, assume remediation data is embedded in scan results (single collection). If split later, use MongoDB transactions or consistent timestamps.

**[Risk] CORS and Cross-Origin Requests**
- **Issue:** If dashboard is on a different origin than API, browser blocks requests.
- **Mitigation:** Set CORS headers in FastAPI. In production, restrict to known dashboard origin; avoid `*` wildcard.

**[Trade-off] Query Flexibility vs. API Stability**
- **Issue:** More query parameters (filters, sorting) mean more complex code and potential bugs.
- **Mitigation:** Start with essential filters (severity, date, repo); add advanced filtering later. Use Pydantic models for input validation.

**[Trade-off] Frontend Bundle Size**
- **Issue:** Charting libraries (Recharts, Chart.js) add ~100KB to bundle.
- **Mitigation:** Use dynamic imports; lazy-load chart components only on Trends/Summary pages. Compression (gzip) reduces overhead in practice.

## Configuration and Environment Variables

**API Server**
```
API_HOST=0.0.0.0
API_PORT=8000
MONGODB_URI=mongodb://user:password@mongodb-host:27017/dependency_check
LOG_LEVEL=INFO
API_CORS_ORIGINS=["http://localhost:3000", "https://dashboard.example.com"]
```

**Dashboard (Optional, if served by API)**
```
REACT_APP_API_URL=http://localhost:8000/api/v1
```

**Kubernetes**
- Store sensitive values (MONGODB_URI) in a Secret named `api-dashboard-credentials`
- Store public config (API_HOST, API_PORT) in a ConfigMap named `api-dashboard-config`
- Mount Secret as environment variables; ConfigMap as a mounted file or env vars

## Deployment & Rollback Strategy

**Initial Deployment:**
1. Create MongoDB indexes on `timestamp`, `severity`, `repo_name` (no downtime)
2. Build and push Docker image for API + Dashboard
3. Create Kubernetes Secret with MongoDB credentials
4. Apply Deployment manifest with image, env vars from Secret/ConfigMap
5. Create Service to expose API and Dashboard
6. Verify health check endpoint responds

**Rollback:**
- Previous Docker image is still in registry; revert Deployment image reference
- If database schema changed (not the case here), use MongoDB `db.collection.revert()` or manual restore
- No data loss expected; only reads from MongoDB

## Open Questions

1. Should API and dashboard be in the same container or separate? (Current design assumes same for simplicity; can split later for independent scaling)
2. What is the expected dashboard user base size? (Affects load testing and connection pool tuning)
3. Should remediation status be tracked within the same MongoDB collection or a separate one?
4. Is there a preference for charting library (Recharts vs. Chart.js vs. Plotly)?
5. Should the API expose "export" endpoints (CSV/PDF) or should the dashboard generate them client-side?
