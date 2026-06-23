import axios from 'axios';

const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000/api/v1';

let lastRequestTime = {};
const DEBOUNCE_TIME = 300; // ms

const apiClient = axios.create({
  baseURL: API_URL,
  timeout: 10000,
});

// Retry logic for transient failures
const retryRequest = async (config, maxRetries = 3, backoffMs = 100) => {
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
        !error.response; // no response = network error

      if (isLastAttempt || !isRetryable) {
        throw error;
      }

      const delay = backoffMs * Math.pow(2, i);
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }
};

// Debounce function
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
  // Health check
  health: () => apiClient.get('/health'),

  // Scans
  getScans: (limit = 20, offset = 0, startDate = null, endDate = null) => {
    const params = { limit, offset };
    if (startDate) params.start_date = startDate;
    if (endDate) params.end_date = endDate;
    return retryRequest({ method: 'GET', url: '/scans', params });
  },

  getScan: (scanId) => retryRequest({ method: 'GET', url: `/scans/${scanId}` }),

  // Vulnerabilities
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

  getRemediationHistory: (vulnerabilityId) =>
    retryRequest({ method: 'GET', url: `/remediation/${vulnerabilityId}/history` }),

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
