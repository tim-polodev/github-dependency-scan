import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import api from '../api/client';
import AgentsMdEditor from '../components/AgentsMdEditor';
import ConfirmPrDialog from '../components/ConfirmPrDialog';
import StageLogsPanel from '../components/StageLogsPanel';
import './Repositories.css';

const EMPTY_OVERRIDE = {
  ai_remediation_enabled: '',
  ai_model: '',
  ai_fallback_model: '',
  ai_max_tokens: '',
  ai_max_retries: '',
  ai_job_timeout_seconds: '',
  ai_job_memory_limit: '',
  ai_job_node_max_old_space_mb: '',
  ai_ignore_unfixed: '',
  fix_breaking_changes: '',
  severity_threshold: '',
};

const DETAIL_TABS = [
  { key: 'settings', label: 'AI Agent Settings' },
  { key: 'agents', label: 'AGENTS.md' },
  { key: 'logs', label: 'Last Scan Logs' },
];

function splitRepo(fullName) {
  const idx = (fullName || '').indexOf('/');
  if (idx <= 0) return { owner: '', repo: '' };
  return { owner: fullName.slice(0, idx), repo: fullName.slice(idx + 1) };
}

function boolToSelect(val) {
  if (val === true) return 'true';
  if (val === false) return 'false';
  return '';
}

function selectToBool(val) {
  if (val === 'true') return true;
  if (val === 'false') return false;
  return null;
}

function toFormState(overrides = {}) {
  return {
    ai_remediation_enabled: boolToSelect(overrides.ai_remediation_enabled),
    ai_model: overrides.ai_model || '',
    ai_fallback_model: overrides.ai_fallback_model || '',
    ai_max_tokens: overrides.ai_max_tokens != null ? String(overrides.ai_max_tokens) : '',
    ai_max_retries: overrides.ai_max_retries != null ? String(overrides.ai_max_retries) : '',
    ai_job_timeout_seconds:
      overrides.ai_job_timeout_seconds != null ? String(overrides.ai_job_timeout_seconds) : '',
    ai_job_memory_limit: overrides.ai_job_memory_limit || '',
    ai_job_node_max_old_space_mb:
      overrides.ai_job_node_max_old_space_mb != null ? String(overrides.ai_job_node_max_old_space_mb) : '',
    ai_ignore_unfixed: boolToSelect(overrides.ai_ignore_unfixed),
    fix_breaking_changes: boolToSelect(overrides.fix_breaking_changes),
    severity_threshold: overrides.severity_threshold || '',
  };
}

function buildSettingsPayload(form) {
  const toIntOrNull = (val) => (val === '' || val == null ? null : parseInt(val, 10));
  return {
    ai_remediation_enabled: selectToBool(form.ai_remediation_enabled),
    ai_model: form.ai_model.trim() || null,
    ai_fallback_model: form.ai_fallback_model.trim() || null,
    ai_max_tokens: toIntOrNull(form.ai_max_tokens),
    ai_max_retries: toIntOrNull(form.ai_max_retries),
    ai_job_timeout_seconds: toIntOrNull(form.ai_job_timeout_seconds),
    ai_job_memory_limit: form.ai_job_memory_limit.trim() || null,
    ai_job_node_max_old_space_mb: toIntOrNull(form.ai_job_node_max_old_space_mb),
    ai_ignore_unfixed: selectToBool(form.ai_ignore_unfixed),
    fix_breaking_changes: selectToBool(form.fix_breaking_changes),
    severity_threshold: form.severity_threshold || null,
  };
}

function AiSettingsFormFields({ form, setForm, defaults, models, isGlobal }) {
  const setField = (key) => (e) => setForm((prev) => ({ ...prev, [key]: e.target.value }));
  const inheritLabel = isGlobal ? 'Use env default' : 'Inherit global';
  const modelListId = isGlobal ? 'global-models-list' : 'repo-models-list';

  return (
    <div className="form-grid">
      <datalist id={modelListId}>
        {(models || []).map((m) => (
          <option key={m} value={m} />
        ))}
      </datalist>

      <label className="form-field">
        <span>AI Auto-Remediation</span>
        <select value={form.ai_remediation_enabled} onChange={setField('ai_remediation_enabled')}>
          <option value="">
            {inheritLabel} ({defaults?.ai_remediation_enabled ? 'Enabled' : 'Disabled'})
          </option>
          <option value="true">Enabled</option>
          <option value="false">Disabled</option>
        </select>
      </label>

      <label className="form-field">
        <span>Primary AI Model</span>
        <input
          type="text"
          list={modelListId}
          value={form.ai_model}
          onChange={setField('ai_model')}
          placeholder={defaults?.ai_model || 'provider/model-id'}
        />
      </label>

      <label className="form-field">
        <span>Fallback AI Model</span>
        <input
          type="text"
          list={modelListId}
          value={form.ai_fallback_model}
          onChange={setField('ai_fallback_model')}
          placeholder={defaults?.ai_fallback_model || 'Optional fallback model'}
        />
      </label>

      <label className="form-field">
        <span>Severity Threshold</span>
        <select value={form.severity_threshold} onChange={setField('severity_threshold')}>
          <option value="">
            {inheritLabel} ({defaults?.severity_threshold || 'HIGH'})
          </option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
      </label>

      <label className="form-field">
        <span>Max Tokens</span>
        <input
          type="number"
          min={1000}
          max={10000000}
          value={form.ai_max_tokens}
          onChange={setField('ai_max_tokens')}
          placeholder={String(defaults?.ai_max_tokens ?? 500000)}
        />
      </label>

      <label className="form-field">
        <span>Max Retries</span>
        <input
          type="number"
          min={1}
          max={10}
          value={form.ai_max_retries}
          onChange={setField('ai_max_retries')}
          placeholder={String(defaults?.ai_max_retries ?? 3)}
        />
      </label>

      <label className="form-field">
        <span>Job Timeout (seconds)</span>
        <input
          type="number"
          min={120}
          max={7200}
          value={form.ai_job_timeout_seconds}
          onChange={setField('ai_job_timeout_seconds')}
          placeholder={String(defaults?.ai_job_timeout_seconds ?? 900)}
        />
      </label>

      <label className="form-field">
        <span>Worker Memory Limit</span>
        <input
          type="text"
          value={form.ai_job_memory_limit}
          onChange={setField('ai_job_memory_limit')}
          placeholder={defaults?.ai_job_memory_limit || '2Gi'}
        />
        <span className="field-hint">Format: e.g. 512Mi, 2Gi, 4Gi</span>
      </label>

      <label className="form-field">
        <span>Node Max Old Space (MB)</span>
        <input
          type="number"
          min={256}
          max={32768}
          value={form.ai_job_node_max_old_space_mb}
          onChange={setField('ai_job_node_max_old_space_mb')}
          placeholder={String(defaults?.ai_job_node_max_old_space_mb ?? 1280)}
        />
      </label>

      <label className="form-field">
        <span>Ignore Unfixed CVEs</span>
        <select value={form.ai_ignore_unfixed} onChange={setField('ai_ignore_unfixed')}>
          <option value="">
            {inheritLabel} ({defaults?.ai_ignore_unfixed ? 'Yes' : 'No'})
          </option>
          <option value="true">Yes</option>
          <option value="false">No</option>
        </select>
      </label>

      <label className="form-field">
        <span>Fix Breaking Changes (npm --force)</span>
        <select value={form.fix_breaking_changes} onChange={setField('fix_breaking_changes')}>
          <option value="">
            {inheritLabel} ({defaults?.fix_breaking_changes ? 'Yes' : 'No'})
          </option>
          <option value="true">Yes</option>
          <option value="false">No</option>
        </select>
      </label>
    </div>
  );
}

function Repositories({ showNotification }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [config, setConfig] = useState(null);
  const [repos, setRepos] = useState([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');

  // Sync panel state
  const [showSyncOverrides, setShowSyncOverrides] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncForm, setSyncForm] = useState({ github_user: '', github_org: '', github_repos: '' });

  // Selected repo & tab
  const [selectedRepo, setSelectedRepo] = useState(searchParams.get('repo') || '');
  const [activeTab, setActiveTab] = useState(() => {
    const t = searchParams.get('tab');
    return ['settings', 'agents', 'logs'].includes(t) ? t : 'settings';
  });
  const [logRefreshSignal, setLogRefreshSignal] = useState(0);
  const detailTabRefs = useRef([]);
  const detailPanelRef = useRef(null);

  // Per-repo AI settings state
  const [repoDefaults, setRepoDefaults] = useState(null);
  const [repoForm, setRepoForm] = useState(EMPTY_OVERRIDE);
  const [settingsLoading, setSettingsLoading] = useState(false);
  const [settingsSaving, setSettingsSaving] = useState(false);

  // Global defaults dialog
  const [globalDialogOpen, setGlobalDialogOpen] = useState(false);
  const [globalForm, setGlobalForm] = useState(EMPTY_OVERRIDE);
  const [globalSaving, setGlobalSaving] = useState(false);
  const globalDialogRef = useRef(null);

  // Manual scan & PR dialog state
  const [scanningRepo, setScanningRepo] = useState('');
  const [prDialogRepo, setPrDialogRepo] = useState('');
  const [prPreflight, setPrPreflight] = useState(null);
  const [prPreflightLoading, setPrPreflightLoading] = useState(false);
  const [prPreflightError, setPrPreflightError] = useState('');
  const [prSubmitting, setPrSubmitting] = useState(false);

  // Cluster capacity & batch scan state
  const [capacity, setCapacity] = useState(null);
  const [selectedRepos, setSelectedRepos] = useState([]);
  const [latestBatch, setLatestBatch] = useState(null);
  const [batchSubmitting, setBatchSubmitting] = useState(false);
  const [batchCancelling, setBatchCancelling] = useState(false);

  const loadCapacityAndBatch = useCallback(async () => {
    try {
      const [capRes, batchRes] = await Promise.all([
        api.getClusterCapacity().catch(() => null),
        api.getScanBatches(1).catch(() => null),
      ]);
      if (capRes?.data) setCapacity(capRes.data);
      const batches = batchRes?.data?.batches || [];
      if (batches.length > 0) setLatestBatch(batches[0]);
    } catch {
      // Non-fatal: UI still functions without capacity telemetry
    }
  }, []);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    try {
      const [cfgRes, reposRes] = await Promise.all([api.getReposConfig(), api.getRepos()]);
      setConfig(cfgRes.data);
      setRepos(reposRes.data?.repos || []);
      await loadCapacityAndBatch();
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to load repositories', 'error');
    } finally {
      setLoading(false);
    }
  }, [showNotification, loadCapacityAndBatch]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  // Auto-refresh repo list every 15s while any manual or AI job is active
  const hasActiveJobs = useMemo(
    () =>
      repos.some(
        (r) =>
          ['PENDING', 'RUNNING'].includes(r.latest_manual_job?.status) ||
          ['PENDING', 'RUNNING'].includes(r.active_ai_job?.status)
      ),
    [repos]
  );

  useEffect(() => {
    if (!hasActiveJobs) return undefined;
    const timer = setInterval(() => {
      api
        .getRepos()
        .then((res) => setRepos(res.data?.repos || []))
        .catch(() => {});
    }, 15000);
    return () => clearInterval(timer);
  }, [hasActiveJobs]);

  const isBatchActive = Boolean(
    latestBatch && ['QUEUED', 'RUNNING'].includes(latestBatch.status)
  );

  useEffect(() => {
    if (!isBatchActive || !latestBatch?.batch_id) return undefined;
    const batchId = latestBatch.batch_id;
    const timer = setInterval(() => {
      Promise.all([
        api.getScanBatch(batchId).catch(() => null),
        api.getClusterCapacity().catch(() => null),
        api.getRepos().catch(() => null),
      ]).then(([bRes, cRes, rRes]) => {
        if (bRes?.data) setLatestBatch(bRes.data);
        if (cRes?.data) setCapacity(cRes.data);
        if (rRes?.data?.repos) setRepos(rRes.data.repos);
      });
    }, 5000);
    return () => clearInterval(timer);
  }, [isBatchActive, latestBatch?.batch_id]);

  useEffect(() => {
    const repoParam = searchParams.get('repo');
    const tabParam = searchParams.get('tab');
    if (repoParam) setSelectedRepo(repoParam);
    if (tabParam && ['settings', 'agents', 'logs'].includes(tabParam)) {
      setActiveTab(tabParam);
    }
  }, [searchParams]);

  const loadRepoSettings = useCallback(
    async (fullName) => {
      const { owner, repo } = splitRepo(fullName);
      if (!owner || !repo) return;
      setSettingsLoading(true);
      try {
        const res = await api.getRepoSettings(owner, repo);
        setRepoDefaults(res.data?.global_defaults || config?.ai_defaults || {});
        setRepoForm(toFormState(res.data?.ai_settings || {}));
      } catch (err) {
        showNotification?.(err.response?.data?.detail || 'Failed to load repo settings', 'error');
      } finally {
        setSettingsLoading(false);
      }
    },
    [config?.ai_defaults, showNotification]
  );

  useEffect(() => {
    if (selectedRepo) {
      loadRepoSettings(selectedRepo);
    }
  }, [selectedRepo, loadRepoSettings]);

  useEffect(() => {
    const dialog = globalDialogRef.current;
    if (!dialog) return;
    if (globalDialogOpen && !dialog.open) {
      setGlobalForm(toFormState(config?.ai_defaults || {}));
      dialog.showModal();
    } else if (!globalDialogOpen && dialog.open) {
      dialog.close();
      dialog.returnValue = '';
    }
  }, [globalDialogOpen, config?.ai_defaults]);

  const selectRepo = (repoName, tab = activeTab) => {
    setSelectedRepo(repoName);
    setActiveTab(tab);
    setSearchParams({ repo: repoName, tab });
    setTimeout(() => {
      detailPanelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 0);
  };

  const handleDetailTabKeyDown = (e, idx) => {
    let nextIdx = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % DETAIL_TABS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + DETAIL_TABS.length) % DETAIL_TABS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = DETAIL_TABS.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      const tabKey = DETAIL_TABS[nextIdx].key;
      setActiveTab(tabKey);
      if (selectedRepo) setSearchParams({ repo: selectedRepo, tab: tabKey });
      detailTabRefs.current[nextIdx]?.focus();
    }
  };

  const handleSyncRepos = async () => {
    setSyncing(true);
    try {
      const payload = {};
      if (syncForm.github_user.trim()) payload.github_user = syncForm.github_user.trim();
      if (syncForm.github_org.trim()) payload.github_org = syncForm.github_org.trim();
      if (syncForm.github_repos.trim()) payload.github_repos = syncForm.github_repos.trim();
      const res = await api.syncRepos(payload);
      showNotification?.(`Synced ${res.data?.synced_count || 0} repositories from GitHub.`, 'success');
      setShowSyncOverrides(false);
      await loadOverview();
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'GitHub repository sync failed', 'error');
    } finally {
      setSyncing(false);
    }
  };

  const handleSaveGlobalDefaults = async () => {
    setGlobalSaving(true);
    try {
      await api.updateGlobalDefaults(buildSettingsPayload(globalForm));
      showNotification?.('Global AI defaults saved.', 'success');
      setGlobalDialogOpen(false);
      await loadOverview();
      if (selectedRepo) await loadRepoSettings(selectedRepo);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to save global defaults', 'error');
    } finally {
      setGlobalSaving(false);
    }
  };

  const handleSaveRepoSettings = async (e) => {
    e.preventDefault();
    const { owner, repo } = splitRepo(selectedRepo);
    if (!owner || !repo) return;
    setSettingsSaving(true);
    try {
      await api.updateRepoSettings(owner, repo, { ai_settings: buildSettingsPayload(repoForm) });
      showNotification?.(`Saved AI settings for ${selectedRepo}.`, 'success');
      await loadOverview();
      await loadRepoSettings(selectedRepo);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to save repo settings', 'error');
    } finally {
      setSettingsSaving(false);
    }
  };

  const handleResetRepoSettings = async () => {
    const { owner, repo } = splitRepo(selectedRepo);
    if (!owner || !repo) return;
    setSettingsSaving(true);
    try {
      await api.updateRepoSettings(owner, repo, { ai_settings: {} });
      setRepoForm(EMPTY_OVERRIDE);
      showNotification?.(`Reset ${selectedRepo} to inherit global AI defaults.`, 'success');
      await loadOverview();
      await loadRepoSettings(selectedRepo);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to reset settings', 'error');
    } finally {
      setSettingsSaving(false);
    }
  };

  const handleManualScan = async (repoName) => {
    const { owner, repo } = splitRepo(repoName);
    if (!owner || !repo) return;
    setScanningRepo(repoName);
    try {
      const res = await api.triggerManualScan(owner, repo, true);
      showNotification?.(
        `Manual scan started (${res.data?.job?.job_name || 'queued'}).`,
        'success'
      );
      await loadOverview();
      selectRepo(repoName, 'logs');
      setLogRefreshSignal((n) => n + 1);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to trigger manual scan', 'error');
    } finally {
      setScanningRepo('');
    }
  };

  const openCreatePrDialog = async (repoName) => {
    const { owner, repo } = splitRepo(repoName);
    if (!owner || !repo) return;
    setPrDialogRepo(repoName);
    setPrPreflight(null);
    setPrPreflightError('');
    setPrPreflightLoading(true);
    try {
      const res = await api.checkExistingPr(owner, repo);
      setPrPreflight(res.data);
    } catch (err) {
      setPrPreflightError(err.response?.data?.detail || 'Failed to check existing PRs on GitHub.');
    } finally {
      setPrPreflightLoading(false);
    }
  };

  const handleConfirmCreatePr = async (confirmDuplicate) => {
    const { owner, repo } = splitRepo(prDialogRepo);
    if (!owner || !repo) return;
    setPrSubmitting(true);
    setPrPreflightError('');
    try {
      const res = await api.createManualPr(owner, repo, confirmDuplicate);
      const targetRepo = prDialogRepo;
      setPrDialogRepo('');
      showNotification?.(
        `Manual PR remediation started (${res.data?.job?.job_name || 'queued'}).`,
        'success'
      );
      await loadOverview();
      selectRepo(targetRepo, 'logs');
      setLogRefreshSignal((n) => n + 1);
    } catch (err) {
      if (err.response?.status === 409 && err.response?.data?.existing_prs) {
        setPrPreflight((prev) => ({
          ...(prev || {}),
          has_existing_pr: true,
          existing_prs: err.response.data.existing_prs,
        }));
        setPrPreflightError(err.response.data.message || 'Confirmation required for duplicate PR.');
      } else {
        setPrPreflightError(err.response?.data?.detail || 'Failed to trigger manual PR creation.');
      }
    } finally {
      setPrSubmitting(false);
    }
  };

  const filteredRepos = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return repos;
    return repos.filter((r) => r.repo_name.toLowerCase().includes(q));
  }, [repos, search]);

  const filteredRepoNames = useMemo(
    () => filteredRepos.map((r) => r.repo_name),
    [filteredRepos]
  );

  const allFilteredSelected =
    filteredRepoNames.length > 0 &&
    filteredRepoNames.every((name) => selectedRepos.includes(name));

  const toggleSelectAllFiltered = () => {
    if (allFilteredSelected) {
      setSelectedRepos((prev) => prev.filter((name) => !filteredRepoNames.includes(name)));
    } else {
      setSelectedRepos((prev) => Array.from(new Set([...prev, ...filteredRepoNames])));
    }
  };

  const toggleRepoSelection = (repoName) => {
    setSelectedRepos((prev) =>
      prev.includes(repoName) ? prev.filter((n) => n !== repoName) : [...prev, repoName]
    );
  };

  const handleBatchScan = async (scanAll) => {
    if (!scanAll && selectedRepos.length === 0) return;
    setBatchSubmitting(true);
    try {
      const payload = scanAll
        ? { scan_all: true, run_remediation: true }
        : { repos: selectedRepos, run_remediation: true };
      const res = await api.triggerBatchScan(payload);
      if (res.data?.batch) setLatestBatch(res.data.batch);
      showNotification?.(res.data?.message || 'Batch scan queued.', 'success');
      if (!scanAll) setSelectedRepos([]);
      await loadCapacityAndBatch();
      const reposRes = await api.getRepos().catch(() => null);
      if (reposRes?.data?.repos) setRepos(reposRes.data.repos);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to start batch scan', 'error');
    } finally {
      setBatchSubmitting(false);
    }
  };

  const handleCancelBatch = async () => {
    if (!latestBatch?.batch_id) return;
    setBatchCancelling(true);
    try {
      const res = await api.cancelScanBatch(latestBatch.batch_id);
      if (res.data?.batch) setLatestBatch(res.data.batch);
      showNotification?.('Cancelled remaining queued repositories.', 'success');
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to cancel batch scan', 'error');
    } finally {
      setBatchCancelling(false);
    }
  };

  const selectedParts = splitRepo(selectedRepo);

  return (
    <div className="repos-page">
      <div className="repos-header">
        <div>
          <h2>Repositories &amp; Centralized AI Agents</h2>
          <div className="repos-config-badges">
            <span className={`config-badge ${config?.github?.has_token ? 'ok' : 'warn'}`}>
              GitHub Token: {config?.github?.has_token ? 'Configured' : 'Missing'}
            </span>
            <span className="config-badge">
              Discovery:{' '}
              {config?.github?.github_repos
                ? 'Explicit list'
                : config?.github?.github_org
                ? `Org: ${config.github.github_org}`
                : config?.github?.github_user
                ? `User: ${config.github.github_user}`
                : 'Authenticated user'}
            </span>
            <span className="config-badge">
              Runner: {config?.execution_mode || 'auto'}
              {config?.namespace ? ` (${config.namespace})` : ''}
            </span>
          </div>
        </div>
        <div className="repos-actions">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setGlobalDialogOpen(true)}
          >
            Global AI Defaults
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setShowSyncOverrides((v) => !v)}
          >
            {showSyncOverrides ? 'Hide Sync Options' : 'Sync Options'}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleSyncRepos}
            disabled={syncing}
          >
            {syncing ? 'Syncing…' : 'Sync Repos from GitHub'}
          </button>
        </div>
      </div>

      {capacity && (
        <div className="capacity-strip" aria-label="Cluster capacity summary">
          <div className="capacity-metrics">
            <span className="config-badge">
              Capacity Mode: {capacity.mode}
              {capacity.nodes_ready > 0 ? ` (${capacity.nodes_ready} node${capacity.nodes_ready === 1 ? '' : 's'})` : ''}
            </span>
            {capacity.available_cpu_m != null && capacity.available_mem_mib != null && (
              <span className="capacity-metric">
                Headroom: <strong>{capacity.available_cpu_m}m CPU</strong> /{' '}
                <strong>{capacity.available_mem_mib} MiB RAM</strong>
              </span>
            )}
            <span className="capacity-metric">
              Scan Jobs:{' '}
              <strong>
                {capacity.active_scan_jobs}/{capacity.max_concurrent_scan_jobs}
              </strong>{' '}
              ({capacity.available_scan_slots} slot{capacity.available_scan_slots === 1 ? '' : 's'} free)
            </span>
            <span className="capacity-metric">
              AI Jobs:{' '}
              <strong>
                {capacity.active_ai_jobs}/{capacity.max_concurrent_ai_jobs}
              </strong>{' '}
              ({capacity.available_ai_slots} free)
            </span>
            {capacity.backpressure_active && (
              <span className="capacity-badge-warn" role="status">
                Backpressure: {capacity.pending_unschedulable_pods} unschedulable Pending pod(s)
              </span>
            )}
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={loadCapacityAndBatch}
          >
            Refresh Capacity
          </button>
        </div>
      )}

      {latestBatch && (
        <div className="batch-panel" aria-live="polite">
          <div className="batch-panel-header">
            <div className="batch-panel-title">
              <span>Batch Scan: {latestBatch.batch_id}</span>
              <span
                className={`status-pill ${
                  latestBatch.status === 'COMPLETED'
                    ? 'status-pass'
                    : latestBatch.status === 'FAILED'
                    ? 'status-fail'
                    : latestBatch.status === 'CANCELLED'
                    ? 'status-muted'
                    : 'status-running'
                }`}
              >
                {latestBatch.status}
              </span>
            </div>
            {isBatchActive && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleCancelBatch}
                disabled={batchCancelling}
              >
                {batchCancelling ? 'Cancelling…' : 'Cancel Remaining'}
              </button>
            )}
          </div>
          {(() => {
            const c = latestBatch.counts || {};
            const total = c.total || 0;
            const done = (c.succeeded || 0) + (c.failed || 0) + (c.cancelled || 0);
            const pct = total > 0 ? Math.round((done / total) * 100) : 0;
            const fillClass =
              latestBatch.status === 'COMPLETED'
                ? 'done'
                : latestBatch.status === 'FAILED'
                ? 'failed'
                : latestBatch.status === 'PARTIAL'
                ? 'partial'
                : '';
            return (
              <>
                <div className="batch-progress-track" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
                  <div className={`batch-progress-fill ${fillClass}`} style={{ width: `${pct}%` }} />
                </div>
                <div className="batch-counts">
                  <span>Total: {total}</span>
                  <span>Queued: {c.queued || 0}</span>
                  <span>Running: {c.running || 0}</span>
                  <span>Succeeded: {c.succeeded || 0}</span>
                  <span>Failed: {c.failed || 0}</span>
                  {(c.cancelled || 0) > 0 && <span>Cancelled: {c.cancelled}</span>}
                  {latestBatch.last_dispatch_reason && latestBatch.last_dispatch_reason !== 'ok' && (
                    <span>Scheduler: {latestBatch.last_dispatch_reason}</span>
                  )}
                </div>
              </>
            );
          })()}
          <div className="batch-repo-chips">
            {(latestBatch.items || []).map((item) => (
              <span
                key={item.repo_name}
                className={`batch-repo-chip ${(item.status || '').toLowerCase()}`}
                title={item.error || item.job_name || item.status}
              >
                {item.repo_name}: {item.status}
              </span>
            ))}
          </div>
        </div>
      )}

      {showSyncOverrides && (
        <div className="sync-panel">
          <h3>Optional GitHub Sync Overrides</h3>
          <p className="muted-text">Leave blank to use the server&apos;s GITHUB_USER / GITHUB_ORG / GITHUB_REPOS config.</p>
          <div className="form-grid" style={{ marginTop: 10 }}>
            <label className="form-field">
              <span>GitHub User</span>
              <input
                type="text"
                value={syncForm.github_user}
                onChange={(e) => setSyncForm((p) => ({ ...p, github_user: e.target.value }))}
                placeholder={config?.github?.github_user || ''}
              />
            </label>
            <label className="form-field">
              <span>GitHub Org</span>
              <input
                type="text"
                value={syncForm.github_org}
                onChange={(e) => setSyncForm((p) => ({ ...p, github_org: e.target.value }))}
                placeholder={config?.github?.github_org || ''}
              />
            </label>
            <label className="form-field">
              <span>Explicit Repos (comma-separated)</span>
              <input
                type="text"
                value={syncForm.github_repos}
                onChange={(e) => setSyncForm((p) => ({ ...p, github_repos: e.target.value }))}
                placeholder="owner/repo1,owner/repo2"
              />
            </label>
          </div>
        </div>
      )}

      {selectedRepo && selectedParts.owner && (
        <div className="detail-panel" ref={detailPanelRef}>
          <div className="detail-header">
            <h3>{selectedRepo}</h3>
            <div className="toolbar-actions">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => handleManualScan(selectedRepo)}
                disabled={scanningRepo === selectedRepo}
              >
                {scanningRepo === selectedRepo ? 'Starting…' : 'Run Manual Scan'}
              </button>
              <button
                type="button"
                className="btn btn-success btn-sm"
                onClick={() => openCreatePrDialog(selectedRepo)}
              >
                Create New PR
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => {
                  setSelectedRepo('');
                  setSearchParams({});
                }}
              >
                Close
              </button>
            </div>
          </div>

          <div className="detail-tablist" role="tablist" aria-label="Repository management tabs">
            {DETAIL_TABS.map((tab, idx) => {
              const isSelected = activeTab === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  role="tab"
                  ref={(el) => { detailTabRefs.current[idx] = el; }}
                  id={`detail-tab-${tab.key}`}
                  aria-selected={isSelected}
                  tabIndex={isSelected ? 0 : -1}
                  className="detail-tab"
                  onClick={() => {
                    setActiveTab(tab.key);
                    setSearchParams({ repo: selectedRepo, tab: tab.key });
                  }}
                  onKeyDown={(e) => handleDetailTabKeyDown(e, idx)}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {activeTab === 'settings' && (
            <div role="tabpanel" aria-labelledby="detail-tab-settings" tabIndex={0}>
              {settingsLoading ? (
                <p className="muted-text">Loading AI agent settings…</p>
              ) : (
                <form onSubmit={handleSaveRepoSettings}>
                  <AiSettingsFormFields
                    form={repoForm}
                    setForm={setRepoForm}
                    defaults={repoDefaults || config?.ai_defaults || {}}
                    models={config?.available_models || []}
                    isGlobal={false}
                  />
                  <div className="form-footer">
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={handleResetRepoSettings}
                      disabled={settingsSaving}
                    >
                      Reset to Global Defaults
                    </button>
                    <button type="submit" className="btn btn-primary" disabled={settingsSaving}>
                      {settingsSaving ? 'Saving…' : 'Save Repo Settings'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}

          {activeTab === 'agents' && (
            <div role="tabpanel" aria-labelledby="detail-tab-agents" tabIndex={0}>
              <AgentsMdEditor
                owner={selectedParts.owner}
                repo={selectedParts.repo}
                showNotification={showNotification}
                onSaved={loadOverview}
              />
            </div>
          )}

          {activeTab === 'logs' && (
            <div role="tabpanel" aria-labelledby="detail-tab-logs" tabIndex={0}>
              <StageLogsPanel
                owner={selectedParts.owner}
                repo={selectedParts.repo}
                showNotification={showNotification}
                autoRefreshSignal={logRefreshSignal}
              />
            </div>
          )}
        </div>
      )}

      <div className="repos-card">
        <div className="repos-filter-row">
          <div className="filter-left-group">
            <input
              type="search"
              className="search-input"
              placeholder="Filter repositories…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Filter repositories"
            />
            <span className="muted-text">
              {filteredRepos.length} of {repos.length} repositories
            </span>
          </div>
          <div className="filter-right-group">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => handleBatchScan(false)}
              disabled={batchSubmitting || selectedRepos.length === 0}
            >
              {batchSubmitting ? 'Queueing…' : `Scan Selected (${selectedRepos.length})`}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => handleBatchScan(true)}
              disabled={batchSubmitting || repos.length === 0}
            >
              Scan All
            </button>
          </div>
        </div>

        <div className="table-scroll">
          <table className="repos-table">
            <thead>
              <tr>
                <th className="select-col">
                  <input
                    type="checkbox"
                    aria-label="Select all filtered repositories"
                    checked={allFilteredSelected}
                    onChange={toggleSelectAllFiltered}
                    disabled={filteredRepos.length === 0}
                  />
                </th>
                <th>Repository</th>
                <th>Vulnerabilities</th>
                <th>AI Agent</th>
                <th>AGENTS.md</th>
                <th>Last Scan</th>
                <th>Latest Job</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading && repos.length === 0 ? (
                <tr>
                  <td colSpan={8} className="muted-text">
                    Loading repositories…
                  </td>
                </tr>
              ) : filteredRepos.length === 0 ? (
                <tr>
                  <td colSpan={8} className="muted-text">
                    No repositories found. Click &ldquo;Sync Repos from GitHub&rdquo; to discover repositories.
                  </td>
                </tr>
              ) : (
                filteredRepos.map((repo) => {
                  const sb = repo.latest_scan?.severity_breakdown || {};
                  const total = repo.latest_scan?.total_vulnerabilities || 0;
                  const job = repo.latest_manual_job;
                  const isSelected = selectedRepo === repo.repo_name;
                  return (
                    <tr key={repo.repo_name} className={isSelected ? 'selected-row' : ''}>
                      <td className="select-col">
                        <input
                          type="checkbox"
                          aria-label={`Select ${repo.repo_name}`}
                          checked={selectedRepos.includes(repo.repo_name)}
                          onChange={() => toggleRepoSelection(repo.repo_name)}
                        />
                      </td>
                      <td>
                        <div className="repo-name-cell">
                          <button
                            type="button"
                            className="repo-link-btn"
                            onClick={() => selectRepo(repo.repo_name, 'settings')}
                          >
                            {repo.repo_name}
                          </button>
                          <span className="repo-submeta">
                            {repo.default_branch}
                            {repo.private ? ' · private' : ''}
                            {!repo.synced ? ' · scanned only' : ''}
                          </span>
                        </div>
                      </td>
                      <td>
                        {repo.latest_scan ? (
                          total > 0 ? (
                            <div className="vuln-chips">
                              {sb.CRITICAL > 0 && <span className="vuln-chip c">C:{sb.CRITICAL}</span>}
                              {sb.HIGH > 0 && <span className="vuln-chip h">H:{sb.HIGH}</span>}
                              {sb.MEDIUM > 0 && <span className="vuln-chip m">M:{sb.MEDIUM}</span>}
                              {sb.LOW > 0 && <span className="vuln-chip l">L:{sb.LOW}</span>}
                            </div>
                          ) : (
                            <span className="vuln-chip clean">0</span>
                          )
                        ) : (
                          <span className="muted-text">—</span>
                        )}
                      </td>
                      <td>
                        <div className="repo-name-cell">
                          <span
                            className={`status-pill ${
                              repo.effective_ai?.ai_remediation_enabled ? 'status-pass' : 'status-muted'
                            }`}
                          >
                            {repo.effective_ai?.ai_remediation_enabled ? 'Enabled' : 'Disabled'} (
                            {repo.effective_ai?.enabled_source})
                          </span>
                          {repo.effective_ai?.ai_model && (
                            <span className="repo-submeta">{repo.effective_ai.ai_model}</span>
                          )}
                        </div>
                      </td>
                      <td>
                        <span className={`status-pill ${repo.has_agents_md ? 'status-info' : 'status-muted'}`}>
                          {repo.has_agents_md ? 'Configured' : 'None'}
                        </span>
                      </td>
                      <td>
                        <span className="repo-submeta">
                          {repo.latest_scan?.timestamp
                            ? new Date(repo.latest_scan.timestamp).toLocaleString()
                            : 'Never'}
                        </span>
                      </td>
                      <td>
                        {(() => {
                          const aiJob = repo.active_ai_job;
                          const aiActive = aiJob && ['PENDING', 'RUNNING'].includes(aiJob.status);
                          if (aiActive) {
                            return (
                              <button
                                type="button"
                                className="status-pill status-running"
                                style={{ border: 'none', cursor: 'pointer' }}
                                title="Click to view live AI remediation logs"
                                onClick={() => selectRepo(repo.repo_name, 'logs')}
                              >
                                AI: {aiJob.status}
                              </button>
                            );
                          }
                          if (!job && !aiJob) {
                            return <span className="muted-text">—</span>;
                          }
                          return (
                            <div className="repo-name-cell">
                              {job && (
                                <span
                                  className={`status-pill ${
                                    job.status === 'SUCCEEDED'
                                      ? 'status-pass'
                                      : job.status === 'FAILED'
                                      ? 'status-fail'
                                      : job.status === 'UNKNOWN'
                                      ? 'status-muted'
                                      : 'status-running'
                                  }`}
                                >
                                  {job.status}
                                </span>
                              )}
                              {aiJob && (
                                <span className="repo-submeta">
                                  AI: {aiJob.status}
                                </span>
                              )}
                            </div>
                          );
                        })()}
                      </td>
                      <td>
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => handleManualScan(repo.repo_name)}
                            disabled={scanningRepo === repo.repo_name}
                          >
                            {scanningRepo === repo.repo_name ? 'Starting…' : 'Scan'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => selectRepo(repo.repo_name, 'logs')}
                          >
                            Logs
                          </button>
                          <button
                            type="button"
                            className="btn btn-success btn-sm"
                            onClick={() => openCreatePrDialog(repo.repo_name)}
                          >
                            Create PR
                          </button>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => selectRepo(repo.repo_name, 'settings')}
                          >
                            Manage
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmPrDialog
        open={Boolean(prDialogRepo)}
        repoName={prDialogRepo}
        preflight={prPreflight}
        loading={prPreflightLoading}
        submitting={prSubmitting}
        error={prPreflightError}
        onCancel={() => {
          setPrDialogRepo('');
          setPrPreflight(null);
          setPrPreflightError('');
        }}
        onConfirm={handleConfirmCreatePr}
      />

      <dialog
        ref={globalDialogRef}
        className="repo-modal"
        aria-labelledby="global-defaults-title"
        onClose={() => {
          if (globalDialogRef.current) globalDialogRef.current.returnValue = '';
          setGlobalDialogOpen(false);
        }}
      >
        <div className="repo-modal-body">
          <h1 id="global-defaults-title" className="repo-modal-title">
            Global AI Agent Defaults
          </h1>
          <p className="repo-modal-subtitle">
            Inherited by every repository unless overridden per repository. Leave blank to fall back to environment
            variables.
          </p>
          <AiSettingsFormFields
            form={globalForm}
            setForm={setGlobalForm}
            defaults={config?.env_defaults || {}}
            models={config?.available_models || []}
            isGlobal={true}
          />
          <div className="repo-modal-actions">
            <button
              type="button"
              className="btn btn-secondary"
              autoFocus
              onClick={() => setGlobalDialogOpen(false)}
              disabled={globalSaving}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={handleSaveGlobalDefaults}
              disabled={globalSaving}
            >
              {globalSaving ? 'Saving…' : 'Save Global Defaults'}
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
}

export default Repositories;
