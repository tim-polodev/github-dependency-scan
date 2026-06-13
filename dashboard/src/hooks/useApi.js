import { useState, useEffect, useCallback } from 'react';
import api from '../api/client';

const CACHE_TTL = 5 * 60 * 1000; // 5 minutes in ms

export const useScans = (limit = 20, offset = 0, startDate = null, endDate = null) => {
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const fetchScans = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.getScans(limit, offset, startDate, endDate);
      setData(response.data);
    } catch (err) {
      setError(err.message || 'Failed to fetch scans');
    } finally {
      setLoading(false);
    }
  }, [limit, offset, startDate, endDate]);

  useEffect(() => {
    fetchScans();
  }, [fetchScans]);

  return { data, loading, error, refetch: fetchScans };
};

export const useVulnerabilities = (severity = null, limit = 50, offset = 0, search = null, status = null) => {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [cache, setCache] = useState({});

  const fetchVulnerabilities = useCallback(async () => {
    const cacheKey = `${severity}|${limit}|${offset}|${search}|${status}`;
    const cachedData = cache[cacheKey];

    if (cachedData && Date.now() - cachedData.timestamp < CACHE_TTL) {
      setData(cachedData.data);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const response = await api.getVulnerabilities(severity, limit, offset, search, status);
      setData(response.data);
      setCache({
        ...cache,
        [cacheKey]: { data: response.data, timestamp: Date.now() },
      });
    } catch (err) {
      setError(err.message || 'Failed to fetch vulnerabilities');
    } finally {
      setLoading(false);
    }
  }, [severity, limit, offset, search, status, cache]);

  useEffect(() => {
    fetchVulnerabilities();
  }, [fetchVulnerabilities]);

  return { data, loading, error, refetch: fetchVulnerabilities };
};

export const useVulnerabilitySummary = () => {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [cache, setCache] = useState({});

  const fetchSummary = useCallback(async () => {
    const cacheKey = 'vulnerability_summary';
    const cachedData = cache[cacheKey];

    if (cachedData && Date.now() - cachedData.timestamp < CACHE_TTL) {
      setData(cachedData.data);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const response = await api.getVulnerabilitySummary();
      setData(response.data);
      setCache({
        [cacheKey]: { data: response.data, timestamp: Date.now() },
      });
    } catch (err) {
      setError(err.message || 'Failed to fetch summary');
    } finally {
      setLoading(false);
    }
  }, [cache]);

  useEffect(() => {
    fetchSummary();
  }, [fetchSummary]);

  return { data, loading, error, refetch: fetchSummary };
};

export const useTrends = (days = 30, startDate = null, endDate = null) => {
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [cache, setCache] = useState({});

  const fetchTrends = useCallback(async () => {
    const cacheKey = `trends|${days}|${startDate}|${endDate}`;
    const cachedData = cache[cacheKey];

    if (cachedData && Date.now() - cachedData.timestamp < CACHE_TTL) {
      setData(cachedData.data);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const response = await api.getTrends(days, startDate, endDate);
      setData(response.data);
      setCache({
        ...cache,
        [cacheKey]: { data: response.data, timestamp: Date.now() },
      });
    } catch (err) {
      setError(err.message || 'Failed to fetch trends');
    } finally {
      setLoading(false);
    }
  }, [days, startDate, endDate, cache]);

  useEffect(() => {
    fetchTrends();
  }, [fetchTrends]);

  return { data, loading, error, refetch: fetchTrends };
};

export const useRemediationStatus = (repository = null) => {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const fetchRemediationStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.getRemediationStatus(repository);
      setData(response.data);
    } catch (err) {
      setError(err.message || 'Failed to fetch remediation status');
    } finally {
      setLoading(false);
    }
  }, [repository]);

  useEffect(() => {
    fetchRemediationStatus();
  }, [fetchRemediationStatus]);

  return { data, loading, error, refetch: fetchRemediationStatus };
};

export const useRepositoryStats = () => {
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const fetchStats = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.getRepositoryStats();
      setData(response.data);
    } catch (err) {
      setError(err.message || 'Failed to fetch repository stats');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStats();
  }, [fetchStats]);

  return { data, loading, error, refetch: fetchStats };
};
