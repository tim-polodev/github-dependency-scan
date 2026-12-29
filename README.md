# Daily Kubernetes Trivy Dependency Scanner

This service runs **Trivy (`trivy fs`)** daily on your GitHub repositories, caches the lightweight Trivy vulnerability database in a Kubernetes Persistent Volume (no Java/ODC or `nvd-mirror` required), archives JSON findings into MongoDB, optionally opens auto-remediation PRs, and sends compact alerts via AWS SNS email.

## Features
* **Lightweight Trivy FS Scanning**: Uses `aquasec/trivy` (`256Mi` request / `768Mi` limit) instead of Java OWASP Dependency-Check + `nvd-mirror`, avoiding multi-GB JVM memory spikes.
* **Automated Discovery**: Scans repositories under a specific GitHub user account, organization, or custom list, skipping archived and forked repos by default (`SKIP_ARCHIVED_REPOS`, `SKIP_FORKED_REPOS`).
* **Single DB Update per Run**: Downloads the Trivy vulnerability DB once (`--download-db-only`) into `/data/trivy-cache` and runs all repo scans with `--skip-db-update`.
* **Hard Job & Command Safeguards**:
  * Kubernetes `activeDeadlineSeconds: 3600`, `backoffLimit: 1`, `ttlSecondsAfterFinished: 86400`, `startingDeadlineSeconds: 600`, `successfulJobsHistoryLimit: 1`, `failedJobsHistoryLimit: 2`.
  * Per-command subprocess timeouts (`CMD_TIMEOUT_SECONDS`, default `600s`; `120s` for git) and HTTP timeouts (`HTTP_TIMEOUT_SECONDS`, default `30s`).
* **Secret Redaction & Bounded Logs**: Masks tokens/credentials before logging and caps `execution_logs` stored in MongoDB (`MAX_LOG_BUFFER_CHARS`, default `1 MiB`).
* **MongoDB Report Archiving**: Reuses a single `MongoClient` per run and preserves the `scan_results` schema (`cve`, `dependency`, `severity`, `cvssv3_score`, `description`).
* **Compact AWS SNS Alerts**: Sends a concise email digest with repository name, total count, and severity breakdown.
* **Safe Automated Remediation**: Checks for an existing open auto-remediation PR **before** running `pip-audit --fix` (pre-installed in image) or `npm audit fix` (Node 22), and stages only dependency/lock files.
* **Repository Storage Persistence**: Optionally preserves cloned repositories under `/data/repos` for fast `git fetch` updates.
* **Conditional Volume Permissions**: Init container only runs `chown -R 1000:1000 /data` when `/data` is not already owned by UID `1000`.

---

## Prerequisites

Before deploying, ensure you have:
1. **A Kubernetes Cluster**: Self-hosted or cloud-based.
2. **GitHub Personal Access Token (PAT)**: With `repo` scope (for private repositories) or `public_repo` (for public repositories only).
3. **AWS SNS Topic**:
   - Create a standard SNS topic in your AWS console (e.g., `DependencyCheckAlerts`).
   - Subscribe your target email address(es) to this topic and confirm the subscription.
   - Secure an IAM Access Key and Secret Key with `sns:Publish` permission on the topic ARN.
4. **MongoDB Instance (Optional)**: A MongoDB database server to archive scan results and execution logs.

---

## Repository Structure & Security

* **`k8s-templates/`**: Generic, public-safe templates with placeholders (tracked in Git).
* **`k8s/`**: Local deployment folder containing active secrets, node names, and connection URIs (**ignored by `.gitignore`**).

---

## Step 1: Build and Push the Docker Image

```bash
# Build for target architecture (e.g., linux/amd64) and push to your registry
docker buildx build --platform linux/amd64 -t your-registry:5000/dependency-scanner:latest --push .
```

---

## Step 2: Configure Kubernetes Manifests

```bash
cp -r k8s-templates k8s
```

Customize the local files in `k8s/`:

### 1. Secrets (`k8s/secret.yaml`)
Fill in base64-encoded credentials (`echo -n "value" | base64`):
```yaml
data:
  GITHUB_TOKEN: "<BASE64_ENCODED_GITHUB_TOKEN>"
  AWS_ACCESS_KEY_ID: "<BASE64_ENCODED_AWS_ACCESS_KEY_ID>"
  AWS_SECRET_ACCESS_KEY: "<BASE64_ENCODED_AWS_SECRET_ACCESS_KEY>"
  MONGO_URI: "<BASE64_ENCODED_MONGO_URI>"
```

### 2. Settings (`k8s/configmap.yaml`)
* Set `GITHUB_USER`, `GITHUB_ORG`, or `GITHUB_REPOS`.
* `SKIP_ARCHIVED_REPOS` / `SKIP_FORKED_REPOS`: Defaults to `"true"`.
* `SEVERITY_THRESHOLD`: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.
* `AWS_REGION` and `AWS_SNS_TOPIC_ARN`.
* `PRESERVE_REPOS`: `"true"` (recommended) to reuse cloned repositories under `/data/repos`.
* `FIX_BREAKING_CHANGES`: `"true"` to pass `--force` to `npm audit fix`.

### 3. Persistent Volume (`k8s/pv.yaml`) & Image (`k8s/cronjob.yaml`, `k8s/manual-job.yaml`)
* Set your host path and worker hostname in `k8s/pv.yaml`.
* Set your registry image in `k8s/cronjob.yaml` and `k8s/manual-job.yaml`.

---

## Step 3: Deploy to Kubernetes

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/pv.yaml
kubectl apply -f k8s/pvc.yaml
kubectl apply -f k8s/secret.yaml
kubectl apply -f k8s/configmap.yaml
kubectl apply -f k8s/cronjob.yaml
```

*(No `nvd-mirror` Deployment is required.)*

---

## Step 4: Verification and Testing

```bash
# Trigger manual run
kubectl apply -f k8s/manual-job.yaml

# Watch logs
kubectl get pods -n dependency-check -w
kubectl logs -f job/dependency-scanner-manual -n dependency-check -c scanner

# Cleanup happens automatically after ttlSecondsAfterFinished (24h), or manually:
kubectl delete job dependency-scanner-manual -n dependency-check
```

---

## Pre-commit Security Scans (Git Hooks)

This repository includes automated pre-commit scanning powered by **Gitleaks** and **Semgrep**.

```bash
./setup-git-hooks.sh
```

---

## Dashboard & API

The project includes a **FastAPI backend** and **React dashboard** backed by MongoDB:

```bash
docker-compose up -d
```

- **Dashboard**: http://localhost:3000
- **API**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs

### Testing

```bash
pytest tests/test_scanner.py -v
```

### Documentation

- **[API Setup Guide](docs/API_SETUP.md)** - API configuration, endpoints, troubleshooting
- **[Dashboard Setup Guide](docs/DASHBOARD_SETUP.md)** - Dashboard development, deployment
