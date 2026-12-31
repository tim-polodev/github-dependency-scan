import React, { useCallback, useEffect, useRef, useState } from 'react';
import api from '../api/client';

const STATUS_META = {
  SUCCESS: { cls: 'status-pass', label: 'Success' },
  SUCCEEDED: { cls: 'status-pass', label: 'Succeeded' },
  PASS: { cls: 'status-pass', label: 'Pass' },
  FAILED: { cls: 'status-fail', label: 'Failed' },
  FAIL: { cls: 'status-fail', label: 'Fail' },
  RUNNING: { cls: 'status-running', label: 'Running' },
  PENDING: { cls: 'status-running', label: 'Pending' },
  SKIPPED: { cls: 'status-skipped', label: 'Skipped' },
  NOT_RUN: { cls: 'status-muted', label: 'Not run' },
  LEGACY: { cls: 'status-info', label: 'Legacy' },
};

function StageLogsPanel({ owner, repo, showNotification, autoRefreshSignal }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [selectedKey, setSelectedKey] = useState('clone');
  const [liveMode, setLiveMode] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const tabRefs = useRef([]);
  const userSelectedRef = useRef(false);
  const logViewerRef = useRef(null);

  useEffect(() => {
    userSelectedRef.current = false;
  }, [owner, repo]);

  const fetchLogs = useCallback(
    async (useLive) => {
      setLoading(true);
      try {
        const res = await api.getRepoLogs(owner, repo, useLive);
        setData(res.data);

        const fetchedStages = res.data?.stages || [];
        if (!userSelectedRef.current && fetchedStages.length > 0) {
          const runningStage = fetchedStages.find(
            (s) => s.status === 'RUNNING' || s.status === 'PENDING'
          );
          const preferredPopulated =
            fetchedStages.find((s) => s.key === 'ai_agent_loop' && (s.logs || '').trim().length > 0) ||
            fetchedStages.find((s) => s.key === 'trivy_scan' && (s.logs || '').trim().length > 0) ||
            fetchedStages.find((s) => (s.logs || '').trim().length > 0);
          const nextStage = runningStage || preferredPopulated;
          if (nextStage) {
            setSelectedKey(nextStage.key);
          }
        }

        const isActive =
          res.data?.active_scanner_job?.status === 'RUNNING' ||
          res.data?.active_scanner_job?.status === 'PENDING' ||
          res.data?.active_ai_job?.status === 'RUNNING' ||
          res.data?.active_ai_job?.status === 'PENDING';
        if (isActive) {
          setAutoRefresh(true);
        }
      } catch (err) {
        showNotification?.(err.response?.data?.detail || 'Failed to load stage logs', 'error');
      } finally {
        setLoading(false);
      }
    },
    [owner, repo, showNotification]
  );

  useEffect(() => {
    fetchLogs(liveMode);
  }, [fetchLogs, liveMode, autoRefreshSignal]);

  useEffect(() => {
    if (!autoRefresh) return undefined;
    const timer = setInterval(() => fetchLogs(true), 5000);
    return () => clearInterval(timer);
  }, [autoRefresh, fetchLogs]);

  const stages = data?.stages || [];
  const activeStage = stages.find((s) => s.key === selectedKey) || stages[0];

  useEffect(() => {
    if (autoScroll && logViewerRef.current) {
      logViewerRef.current.scrollTop = logViewerRef.current.scrollHeight;
    }
  }, [activeStage?.key, activeStage?.logs, autoScroll]);

  const handleToggleAutoScroll = () => {
    setAutoScroll((prev) => {
      const next = !prev;
      if (next && logViewerRef.current) {
        logViewerRef.current.scrollTop = logViewerRef.current.scrollHeight;
      }
      return next;
    });
  };

  const handleKeyDown = (e, idx) => {
    if (!stages.length) return;
    let nextIdx = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % stages.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + stages.length) % stages.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = stages.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      userSelectedRef.current = true;
      setSelectedKey(stages[nextIdx].key);
      tabRefs.current[nextIdx]?.focus();
    }
  };

  const handleCopyLogs = async () => {
    if (!activeStage?.logs) return;
    try {
      await navigator.clipboard.writeText(activeStage.logs);
      showNotification?.(`Copied ${activeStage.label} logs.`, 'success', 2500);
    } catch {
      showNotification?.('Clipboard copy unavailable.', 'error');
    }
  };

  const lastScan = data?.last_scan;
  const lastAi = data?.last_ai_run;
  const gates = lastAi?.gates || {};

  return (
    <div className="stage-logs-panel">
      <div className="section-toolbar">
        <div>
          <h3>Last Scan Logs by Stage</h3>
          <p className="muted-text">
            {lastScan
              ? `Last scan: ${new Date(lastScan.timestamp).toLocaleString()} (${lastScan.total_vulnerabilities} vulns${lastScan.trigger_mode ? `, ${lastScan.trigger_mode}` : ''})`
              : 'No completed scan recorded in MongoDB yet.'}
          </p>
        </div>
        <div className="toolbar-actions">
          <label className="inline-toggle">
            <input
              type="checkbox"
              checked={liveMode}
              onChange={(e) => setLiveMode(e.target.checked)}
            />
            <span>Prefer live K8s logs</span>
          </label>
          <label className="inline-toggle">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
            />
            <span>Auto-refresh (5s)</span>
          </label>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => fetchLogs(liveMode)}
            disabled={loading}
          >
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={handleCopyLogs}
            disabled={!activeStage?.logs}
          >
            Copy Logs
          </button>
        </div>
      </div>

      {lastAi && (
        <div className="ai-run-strip">
          <span className={`status-pill ${(STATUS_META[lastAi.status] || STATUS_META.NOT_RUN).cls}`}>
            AI: {lastAi.status}
          </span>
          {lastAi.model && <span>Model: <code>{lastAi.model}</code></span>}
          <span>Tokens: <strong>{(lastAi.total_tokens || 0).toLocaleString()}</strong></span>
          {Object.keys(gates).length > 0 && (
            <span className="gate-pills">
              {['trivy_rescan', 'build_and_test', 'security_and_diff'].map((gKey) => {
                if (!(gKey in gates)) return null;
                const passed = Boolean(gates[gKey]?.passed);
                const label = gKey === 'trivy_rescan' ? 'Trivy' : gKey === 'build_and_test' ? 'Build/Test' : 'Security';
                return (
                  <span key={gKey} className={`status-pill ${passed ? 'status-pass' : 'status-fail'}`}>
                    {label}: {passed ? 'PASS' : 'FAIL'}
                  </span>
                );
              })}
            </span>
          )}
          {lastAi.pr_url && (
            <a href={lastAi.pr_url} target="_blank" rel="noopener noreferrer" className="pr-link">
              View AI PR ↗
            </a>
          )}
        </div>
      )}

      <div className="stage-tablist" role="tablist" aria-label="Pipeline scan stages">
        {stages.map((stage, idx) => {
          const meta = STATUS_META[stage.status] || STATUS_META.NOT_RUN;
          const isSelected = activeStage?.key === stage.key;
          return (
            <button
              key={stage.key}
              type="button"
              role="tab"
              ref={(el) => { tabRefs.current[idx] = el; }}
              id={`stage-tab-${stage.key}`}
              aria-selected={isSelected}
              tabIndex={isSelected ? 0 : -1}
              className="stage-tab"
              onClick={() => {
                userSelectedRef.current = true;
                setSelectedKey(stage.key);
              }}
              onKeyDown={(e) => handleKeyDown(e, idx)}
            >
              <span className="stage-tab-label">{stage.label}</span>
              <span className={`status-pill ${meta.cls}`}>{meta.label}</span>
            </button>
          );
        })}
      </div>

      {activeStage && (
        <div
          role="tabpanel"
          aria-labelledby={`stage-tab-${activeStage.key}`}
          tabIndex={0}
          className="stage-tabpanel"
        >
          <div className="log-meta-bar">
            <span>
              Stage: <strong>{activeStage.label}</strong>
            </span>
            <span>
              Source: <code>{activeStage.source}</code>
            </span>
            {activeStage.started_at && (
              <span>Started: {new Date(activeStage.started_at).toLocaleString()}</span>
            )}
            {activeStage.ended_at && (
              <span>Ended: {new Date(activeStage.ended_at).toLocaleString()}</span>
            )}
          </div>
          <div className="log-viewer-wrapper">
            <pre ref={logViewerRef} className="log-viewer">
              {activeStage.logs && activeStage.logs.trim()
                ? activeStage.logs
                : loading
                ? 'Loading logs…'
                : 'No logs captured for this stage.'}
            </pre>
            <button
              type="button"
              className="log-autoscroll-btn"
              aria-pressed={autoScroll}
              onClick={handleToggleAutoScroll}
              title={
                autoScroll
                  ? 'Auto-scroll to bottom on refresh is enabled (click to disable)'
                  : 'Auto-scroll to bottom on refresh is disabled (click to enable)'
              }
            >
              ↓ Auto-scroll: {autoScroll ? 'ON' : 'OFF'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export default StageLogsPanel;
