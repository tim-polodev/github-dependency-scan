import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../api/client';
import { ExternalIcon, RefreshIcon } from '../components/Icons';
import { formatCompactNumber, formatDuration } from '../utils/formatters';
import './Repositories.css';

function Remediation({ showNotification }) {
  const [overview, setOverview] = useState(null);
  const [statusData, setStatusData] = useState(null);
  const [aiRuns, setAiRuns] = useState([]);
  const [loading, setLoading] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [ovRes, stRes, aiRes] = await Promise.all([
        api.getOverview(),
        api.getRemediationStatus(),
        api.getAiRemediationRuns(null, 40),
      ]);
      setOverview(ovRes.data);
      setStatusData(stRes.data);
      setAiRuns(aiRes.data?.runs || []);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to load remediation telemetry', 'error');
    } finally {
      setLoading(false);
    }
  }, [showNotification]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  return (
    <div className="page-shell">
      <div className="page-header">
        <div>
          <h2 className="page-title">AI Remediation</h2>
          <p className="page-subtitle">
            Scanner job health, Tier-2 OpenCode runs, verification gates, and opened pull requests.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={loadData} disabled={loading}>
            <RefreshIcon size={14} /> {loading ? 'Refreshing…' : 'Refresh'}
          </button>
          <Link to="/repos" className="btn btn-primary">
            Manage Repos &amp; AI
          </Link>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card" style={{ '--kpi-accent': '#4f46e5' }}>
          <span className="kpi-label">Scanner Jobs</span>
          <span className="kpi-value">{statusData ? statusData.total_jobs || 0 : '—'}</span>
          <span className="kpi-meta">
            {statusData ? `${statusData.succeeded || 0} succeeded · ${statusData.failed || 0} failed` : 'Loading…'}
          </span>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#16a34a' }}>
          <span className="kpi-label">AI Pass Rate</span>
          <span className="kpi-value">{overview ? `${overview.ai_pass_rate_pct}%` : '—'}</span>
          <div className="kpi-bar" aria-hidden="true">
            <div
              className="kpi-bar-fill"
              style={{ width: `${overview ? overview.ai_pass_rate_pct : 0}%` }}
            />
          </div>
          <span className="kpi-meta">
            {overview ? `${overview.ai_pass_count} passed · ${overview.ai_fail_count} failed` : 'Loading…'}
          </span>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#8b5cf6' }}>
          <span className="kpi-label">Total AI Tokens</span>
          <span className="kpi-value">
            {overview ? formatCompactNumber(overview.ai_total_tokens) : '—'}
          </span>
          <span className="kpi-meta">
            {overview ? `${(overview.ai_total_tokens || 0).toLocaleString()} tokens across ${overview.ai_runs_total} runs` : 'Loading…'}
          </span>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#0ea5e9' }}>
          <span className="kpi-label">Tracked AI Runs</span>
          <span className="kpi-value">{aiRuns.length}</span>
          <span className="kpi-meta">Most recent OpenCode jobs</span>
        </div>
      </div>

      <div className="panel-card">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">Tier-2 AI Remediation Runs</h3>
            <p className="panel-subtitle">Each run must pass Trivy re-scan, build/test, and security/diff policy gates</p>
          </div>
        </div>
        {loading && aiRuns.length === 0 ? (
          <div className="empty-state">Loading AI remediation runs…</div>
        ) : aiRuns.length === 0 ? (
          <div className="empty-state">No AI remediation runs recorded yet.</div>
        ) : (
          <div className="table-region" tabIndex={0} role="region" aria-label="AI remediation runs">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Repository</th>
                  <th>Timestamp</th>
                  <th>Status</th>
                  <th>Model</th>
                  <th>Duration</th>
                  <th>Tokens</th>
                  <th>Gates</th>
                  <th>Failure / PR</th>
                  <th>Logs</th>
                </tr>
              </thead>
              <tbody>
                {aiRuns.map((run, idx) => {
                  const gates = run.gates || {};
                  return (
                    <tr key={`${run.job_name || run.repo_name}-${idx}`}>
                      <td>
                        <Link
                          to={`/repos?repo=${encodeURIComponent(run.repo_name)}&tab=settings`}
                          className="inline-link"
                        >
                          {run.repo_name}
                        </Link>
                      </td>
                      <td className="muted-text" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                        {run.timestamp ? new Date(run.timestamp).toLocaleString() : '—'}
                      </td>
                      <td>
                        <span className={`status-pill ${run.status === 'PASS' ? 'status-pass' : 'status-fail'}`}>
                          {run.status}
                        </span>
                      </td>
                      <td className="mono muted-text" style={{ fontSize: 11.5 }}>{run.model || '—'}</td>
                      <td className="tabular-nums">{formatDuration(run.duration_seconds)}</td>
                      <td className="tabular-nums" title={`${(run.input_tokens || 0).toLocaleString()} in / ${(run.output_tokens || 0).toLocaleString()} out`}>
                        {formatCompactNumber(run.total_tokens)}
                      </td>
                      <td>
                        <div className="gate-pills">
                          {['trivy_rescan', 'build_and_test', 'security_and_diff'].map((gKey) => {
                            if (!(gKey in gates)) return null;
                            const ok = Boolean(gates[gKey]?.passed);
                            const label = gKey === 'trivy_rescan' ? 'Trivy' : gKey === 'build_and_test' ? 'Build' : 'Sec';
                            return (
                              <span
                                key={gKey}
                                title={`${gKey}: ${ok ? 'PASS' : 'FAIL'}`}
                                className={`status-pill ${ok ? 'status-pass' : 'status-fail'}`}
                                style={{ fontSize: 10.5, padding: '1px 6px' }}
                              >
                                {label}: {ok ? '✓' : '✕'}
                              </span>
                            );
                          })}
                        </div>
                      </td>
                      <td style={{ maxWidth: 220 }}>
                        {run.pr_url ? (
                          <a href={run.pr_url} target="_blank" rel="noopener noreferrer" className="inline-link">
                            View PR <ExternalIcon size={11} />
                          </a>
                        ) : run.failure_reason ? (
                          <span
                            className="muted-text"
                            style={{
                              fontSize: 11.5,
                              display: 'block',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                            title={run.failure_reason}
                          >
                            {run.failure_reason}
                          </span>
                        ) : (
                          <span className="muted-text">—</span>
                        )}
                      </td>
                      <td>
                        <Link
                          to={`/repos?repo=${encodeURIComponent(run.repo_name)}&tab=logs`}
                          className="btn btn-secondary btn-sm"
                        >
                          Stage Logs
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default Remediation;
