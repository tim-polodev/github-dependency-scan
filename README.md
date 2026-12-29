# Daily Kubernetes Trivy Dependency Scanner

This service runs **Trivy (`trivy fs`)** daily on your GitHub repositories, caches the lightweight Trivy vulnerability database in a Kubernetes Persistent Volume, archives JSON findings into MongoDB, applies a **2-Tier Hybrid Auto-Remediation** flow (deterministic fast-path + optional sandboxed **OpenCode AI** Kubernetes Jobs), and sends compact alerts via AWS SNS email.

## Features
* **Lightweight Trivy FS Scanning**: Uses `aquasec/trivy` (`256Mi` request / `768Mi` limit) with a single DB update per run (`--download-db-only` + `--skip-db-update`).
* **2-Tier Hybrid Auto-Remediation**:
  * **Tier 1 (Fast Path, $0 LLM cost)**: Skips repos with an open remediation PR, runs `pip-audit --fix` (Python) and `npm audit fix` (Node 22), and re-scans with Trivy. If all HIGH/CRITICAL CVEs are resolved, opens a PR directly.
  * **Tier 2 (Sandboxed AI Remediation Job)**: When CVEs remain (breaking major bumps, transitive overrides, source-code migrations), spawns an isolated, ephemeral Kubernetes `Job` powered by **OpenCode** with **any OpenAI-compatible provider** configured via ConfigMap + Secret.
* **Split-Privilege Worker Pod**:
  * `initContainer: clone-repo` — holds read-only `GITHUB_TOKEN`, clones repo into a shared `emptyDir`, scrubs credentials from `.git/config`.
  * `initContainer: ai-agent-loop` — runs OpenCode + 3 deterministic verification gates with **no GitHub token, no AWS credentials, and no MongoDB URI**.
  * `container: pr-publisher` — independently re-verifies diff policy (blocks `.github/workflows/`, `.env*`, secrets, deleted tests, and `.skip`/`@pytest.mark.skip`), pushes branch, opens PR (never blind auto-merge) or `[NEEDS HUMAN]` Issue, logs telemetry to MongoDB, and alerts via SNS.
* **3 Mandatory Remediation Gates**:
  1. **Trivy Re-scan**: `0` remaining target CVEs and `0` newly introduced HIGH/CRITICAL CVEs.
  2. **Build & Test**: Runs ecosystem build/test commands (`npm ci`/`build`/`test`, `pytest`, `go test`).
  3. **Security & Diff Policy**: Enforces forbidden-path and anti-test-tampering checks plus `gitleaks`.
* **Provider-Agnostic & Configurable**: No hardcoded AI providers or models. Bring any OpenAI-compatible endpoint via `opencode-config` ConfigMap and `ai-provider-secrets` Secret. Budget cap (`AI_MAX_BUDGET_USD`, default `1.0`), retry limit (`AI_MAX_RETRIES`, default `3`), concurrency (`AI_MAX_CONCURRENT_JOBS`, default `1`), and pod resources are all configurable.
* **Automated Discovery & Safety Limits**: Skips archived/forked repos by default, enforces subprocess/HTTP timeouts, masks tokens/API keys in logs, and bounds MongoDB execution logs (`MAX_LOG_BUFFER_CHARS`).

---

## Prerequisites

1. **A Kubernetes Cluster** (self-hosted or cloud-based).
2. **GitHub Personal Access Token (PAT)** with `repo` (private repos) or `public_repo` scope.
3. **AWS SNS Topic** (for email alerts) and IAM keys with `sns:Publish`.
4. **MongoDB Instance (Optional)** to archive `scan_results`, `execution_logs`, and `ai_remediations`.
5. **OpenAI-Compatible LLM API Key(s) (Optional)** if enabling Tier-2 AI remediation (`AI_REMEDIATION_ENABLED="true"`).

---

## Repository Structure & Security

* **`k8s-templates/`**: Generic, public-safe templates with placeholders (tracked in Git).
* **`k8s/`**: Local deployment folder containing active secrets, node names, and provider configs (**ignored by `.gitignore`**).

---

## Step 1: Build and Push Container Images

```bash
# 1. Scanner image (CronJob + Tier-1 fast path)
docker buildx build --platform linux/amd64 \
  -t ghcr.io/your-org/dependency-scanner:latest \
  --push .

# 2. AI remediator worker image (Tier-2 ephemeral K8s Jobs)
docker buildx build --platform linux/amd64 \
  -f Dockerfile.remediator \
  -t ghcr.io/your-org/dependency-remediator:latest \
  --push .
```

---

## Step 2: Configure Kubernetes Manifests

```bash
cp -r k8s-templates k8s
```

### 1. Secrets (`k8s/secret.yaml` and `k8s/ai-provider-secret.yaml`)
Fill in base64-encoded credentials (`echo -n "value" | base64`):
* `k8s/secret.yaml`: `GITHUB_TOKEN`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `MONGO_URI`.
* `k8s/ai-provider-secret.yaml`: API keys matching the `{env:...}` placeholders in `k8s/opencode-configmap.yaml`.

### 2. OpenAI-Compatible Provider Config (`k8s/opencode-configmap.yaml`)
Define one or more OpenAI-compatible providers using `@ai-sdk/openai-compatible` and `{env:VAR_NAME}` secret substitution:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "provider": {
    "primary-provider": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Primary Provider",
      "options": {
        "baseURL": "https://api.example-provider.com/v1",
        "apiKey": "{env:PRIMARY_AI_API_KEY}"
      },
      "models": {
        "your-default-model": {
          "name": "Default Model",
          "reasoning": true,
          "tool_call": true
        }
      }
    }
  }
}
```

### 3. Settings (`k8s/configmap.yaml`)

| Variable | Default | Description |
| --- | --- | --- |
| `GITHUB_USER` / `GITHUB_ORG` / `GITHUB_REPOS` | — | Target repository discovery |
| `SEVERITY_THRESHOLD` | `HIGH` | Minimum severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) |
| `PRESERVE_REPOS` | `true` | Reuse cloned repos under `/data/repos` |
| `FIX_BREAKING_CHANGES` | `false` | Pass `--force` to `npm audit fix` |
| `AI_REMEDIATION_ENABLED` | `false` | Enable Tier-2 OpenCode K8s Jobs |
| `AI_MODEL` | `""` | Primary model as `<provider-id>/<model-id>` |
| `AI_FALLBACK_MODEL` | `""` | Optional fallback model on provider/rate-limit errors |
| `AI_MAX_BUDGET_USD` | `1.0` | Configurable per-repo LLM budget cap (USD) |
| `AI_INPUT_COST_PER_1M_USD` | `0.27` | Fallback input token pricing if provider omits `cost` |
| `AI_OUTPUT_COST_PER_1M_USD` | `1.10` | Fallback output token pricing if provider omits `cost` |
| `AI_MAX_RETRIES` | `3` | Max agent repair attempts per repo |
| `AI_MAX_CONCURRENT_JOBS` | `1` | Max simultaneous remediation Jobs |
| `AI_JOB_TIMEOUT_SECONDS` | `900` | `activeDeadlineSeconds` per Job |
| `AI_JOB_IMAGE` | `""` | Registry image built from `Dockerfile.remediator` |
| `AI_JOB_CPU_REQUEST` / `LIMIT` | `250m` / `1000m` | Worker pod CPU resources |
| `AI_JOB_MEMORY_REQUEST` / `LIMIT` | `512Mi` / `2Gi` | Worker pod memory resources |

### 4. Storage & Images
* Set your host path and worker hostname in `k8s/pv.yaml`.
* Set your scanner image in `k8s/cronjob.yaml` and `k8s/manual-job.yaml`.
* Review `k8s/networkpolicy.yaml` if your MongoDB lives inside the cluster or needs custom egress.

---

## Step 3: Deploy to Kubernetes

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/rbac.yaml
kubectl apply -f k8s/networkpolicy.yaml
kubectl apply -f k8s/pv.yaml
kubectl apply -f k8s/pvc.yaml
kubectl apply -f k8s/secret.yaml
kubectl apply -f k8s/ai-provider-secret.yaml
kubectl apply -f k8s/opencode-configmap.yaml
kubectl apply -f k8s/configmap.yaml
kubectl apply -f k8s/cronjob.yaml
```

---

## Step 4: Verification and Testing

```bash
# Trigger manual scan
kubectl apply -f k8s/manual-job.yaml

# Watch scanner and any spawned AI remediation Jobs
kubectl get jobs,pods -n dependency-check -w
kubectl logs -f job/dependency-scanner-manual -n dependency-check -c scanner

# Inspect an AI remediation Job's stages
kubectl logs job/<ai-job-name> -n dependency-check -c clone-repo
kubectl logs job/<ai-job-name> -n dependency-check -c ai-agent-loop
kubectl logs job/<ai-job-name> -n dependency-check -c pr-publisher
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
pytest tests/test_scanner.py tests/test_ai_remediation.py -v
```
