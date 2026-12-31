import axios from 'axios';

const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000/api/v1';
const ROOT_URL = API_URL.replace(/\/api\/v1\/?$/, '');

const apiClient = axios.create({
  baseURL: API_URL,
  timeout: 15000,
});

// Retry logic for transient failures on idempotent GET requests
const retryRequest = async (config, maxRetries = 3, backoffMs = 150) => {
  for (let i = 0; i < maxRetries; i++) {
    try {
      return await apiClient(config);
    } catch (error) {
      const isLastAttempt = i === maxRetries - 1;
      const isRetryable =
        error.response?.status >= 500 ||
        error.code === 'ECONNABORTED' ||
        error.code === 'ERR_NETWORK' ||
        error.code === 'ERR_CONNECTION_REFUSED' ||
        !error.response;

      if (isLastAttempt || !isRetryable) {
        throw error;
      }

      const delay = backoffMs * Math.pow(2, i);
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }
};

export const debounce = (func, wait) => {
  let timeout;
  return function executedFunction(...args) {
    const later = () => {
      clearTimeout(timeout);
      func(...args);
    };
    clearTimeout(timeout);
    timeout = setTimeout(later, wait);
  };
};

export const api = {
  // Health check (served at root /health, outside /api/v1)
  health: () => axios.get(`${ROOT_URL}/health`, { timeout: 5000 }),

  // Posture & Analytics (deduplicated live telemetry endpoints)
  getOverview: () => retryRequest({ method: 'GET', url: '/grafana/overview' }),

  getPostureRepos: (onlyVulnerable = false) =>
    retryRequest({
      method: 'GET',
      url: '/grafana/repos',
      params: onlyVulnerable ? { only_vulnerable: true } : {},
    }),

  getPostureTrends: (from = null, to = null) => {
    const params = {};
    if (from) params.from = from;
    if (to) params.to = to;
    return retryRequest({ method: 'GET', url: '/grafana/trends', params });
  },

  getCurrentVulnerabilities: (repo = null, severity = null, limit = 500) => {
    const params = { limit };
    if (repo) params.repo = repo;
    if (severity) params.severity = severity;
    return retryRequest({ method: 'GET', url: '/grafana/vulnerabilities', params });
  },

  getAiRemediations: (limit = 50, repo = null) => {
    const params = { limit };
    if (repo) params.repo = repo;
    return retryRequest({ method: 'GET', url: '/grafana/ai-remediations', params });
  },

  getAiTokenTrends: (from = null, to = null) => {
    const params = {};
    if (from) params.from = from;
    if (to) params.to = to;
    return retryRequest({ method: 'GET', url: '/grafana/ai-token-trends', params });
  },

  getExecutions: (limit = 30) =>
    retryRequest({ method: 'GET', url: '/grafana/executions', params: { limit } }),

  // Scans
  getScans: (limit = 20, offset = 0, repoName = null, startDate = null, endDate = null) => {
    const params = { limit, offset };
    if (repoName) params.repo_name = repoName;
    if (startDate) params.start_date = startDate;
    if (endDate) params.end_date = endDate;
    return retryRequest({ method: 'GET', url: '/scans', params });
  },

  getScan: (scanId) => retryRequest({ method: 'GET', url: `/scans/${scanId}` }),

  // Vulnerabilities (historical)
  getVulnerabilities: (severity = null, limit = 50, offset = 0, search = null, repoName = null) => {
    const params = { limit, offset };
    if (severity) params.severity = severity;
    if (search) params.search = search;
    if (repoName) params.repo_name = repoName;
    return retryRequest({ method: 'GET', url: '/vulnerabilities', params });
  },

  getVulnerabilitySummary: () => retryRequest({ method: 'GET', url: '/vulnerabilities/summary' }),

  // Remediation
  getRemediationStatus: (repository = null) => {
    const params = {};
    if (repository) params.repository = repository;
    return retryRequest({ method: 'GET', url: '/remediation/status', params });
  },

  getAiRemediationRuns: (repoName = null, limit = 30) => {
    const params = { limit };
    if (repoName) params.repo_name = repoName;
    return retryRequest({ method: 'GET', url: '/remediation/ai-runs', params });
  },

  getRemediationHistory: (vulnerabilityId) =>
    retryRequest({ method: 'GET', url: `/remediation/${vulnerabilityId}/history` }),

  // Repositories, Centralized AI Settings, AGENTS.md, Stage Logs & Manual Actions
  getReposConfig: () => retryRequest({ method: 'GET', url: '/repos/config' }),

  updateGlobalDefaults: (payload) =>
    apiClient.put('/repos/defaults', payload, { timeout: 15000 }),

  syncRepos: (payload = {}) =>
    apiClient.post('/repos/sync', payload, { timeout: 30000 }),

  getRepos: () => retryRequest({ method: 'GET', url: '/repos' }),

  getRepoSettings: (owner, repo) =>
    retryRequest({ method: 'GET', url: `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/settings` }),

  updateRepoSettings: (owner, repo, payload) =>
    apiClient.put(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/settings`, payload, { timeout: 15000 }),

  getAgentsMd: (owner, repo, includeGithub = false) =>
    apiClient.get(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/agents-md`,
      { params: includeGithub ? { include_github: true } : {}, timeout: 30000 }
    ),

  saveAgentsMd: (owner, repo, content) =>
    apiClient.put(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/agents-md`,
      { content },
      { timeout: 15000 }
    ),

  pushAgentsMd: (owner, repo, payload) =>
    apiClient.post(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/agents-md/push`,
      payload,
      { timeout: 30000 }
    ),

  getRepoLogs: (owner, repo, live = false) =>
    apiClient.get(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/logs`,
      { params: live ? { live: true } : {}, timeout: 30000 }
    ),

  triggerManualScan: (owner, repo, runRemediation = true) =>
    apiClient.post(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/scan`,
      { run_remediation: runRemediation },
      { timeout: 30000 }
    ),

  checkExistingPr: (owner, repo) =>
    apiClient.get(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pr-check`,
      { timeout: 30000 }
    ),

  createManualPr: (owner, repo, confirmDuplicate = false) =>
    apiClient.post(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/create-pr`,
      { confirm_duplicate: confirmDuplicate },
      { timeout: 30000 }
    ),

  getLatestRepoJobs: (owner, repo) =>
    apiClient.get(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/jobs/latest`,
      { timeout: 15000 }
    ),

  // Cluster capacity & parallel multi-repo batch scanning
  getClusterCapacity: () => retryRequest({ method: 'GET', url: '/repos/cluster-capacity' }),

  triggerBatchScan: (payload) =>
    apiClient.post('/repos/scan-batch', payload, { timeout: 30000 }),

  getScanBatches: (limit = 10) =>
    retryRequest({ method: 'GET', url: '/repos/scan-batches', params: { limit } }),

  getScanBatch: (batchId) =>
    apiClient.get(`/repos/scan-batches/${encodeURIComponent(batchId)}`, { timeout: 15000 }),

  cancelScanBatch: (batchId) =>
    apiClient.post(`/repos/scan-batches/${encodeURIComponent(batchId)}/cancel`, {}, { timeout: 15000 }),

  // Statistics
  getTrends: (days = 30, startDate = null, endDate = null) => {
    const params = { days };
    if (startDate) params.start_date = startDate;
    if (endDate) params.end_date = endDate;
    return retryRequest({ method: 'GET', url: '/statistics/trends', params });
  },

  getRepositoryStats: () => retryRequest({ method: 'GET', url: '/statistics/by_repo' }),

  getRemediationRate: () => retryRequest({ method: 'GET', url: '/statistics/remediation_rate' }),
};

export default api;
