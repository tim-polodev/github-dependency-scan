import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import api from '../api/client';
import SeverityPieChart from '../components/SeverityPieChart';
import TrendChart from '../components/TrendChart';
import { ClockIcon, ExternalIcon, RefreshIcon } from '../components/Icons';
import { formatCompactNumber, formatDuration, formatRelativeTime } from '../utils/formatters';
import './Dashboard.css';

function Dashboard({ showNotification }) {
  const navigate = useNavigate();
  const [overview, setOverview] = useState(null);
  const [trends, setTrends] = useState([]);
  const [vulnRepos, setVulnRepos] = useState([]);
  const [aiRuns, setAiRuns] = useState([]);
  const [executions, setExecutions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [ovRes, trRes, rpRes, aiRes, exRes] = await Promise.all([
        api.getOverview(),
        api.getPostureTrends(),
        api.getPostureRepos(true),
        api.getAiRemediations(6),
        api.getExecutions(6),
      ]);
      setOverview(ovRes.data);
      setTrends(trRes.data?.points || []);
      setVulnRepos(rpRes.data?.repos || []);
      setAiRuns(aiRes.data?.runs || []);
      setExecutions(exRes.data?.executions || []);
    } catch (err) {
      const msg = err.response?.data?.detail || err.message || 'Failed to load dashboard overview';
      setError(msg);
      showNotification?.(msg, 'error');
    } finally {
      setLoading(false);
    }
  }, [showNotification]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const tracked = overview?.tracked_repos ?? 0;
  const vulnCount = overview?.vulnerable_repos ?? 0;
  const cleanCount = Math.max(0, tracked - vulnCount);
  const cleanPct = tracked > 0 ? Math.round((cleanCount / tracked) * 100) : 100;

  return (
    <div className="page-shell">
      <div className="page-header">
        <div>
          <h2 className="page-title">Security Posture Overview</h2>
          <p className="page-subtitle dashboard-last-scan">
            <ClockIcon size={13} />
            {overview?.last_scan_time
              ? `Last scan ${formatRelativeTime(overview.last_scan_time)} (${new Date(overview.last_scan_time).toLocaleString()})`
              : 'No scan completed yet'}
            {overview?.last_job_status && (
              <span
                className={`status-pill ${
                  overview.last_job_status === 'SUCCESS'
                    ? 'status-pass'
                    : overview.last_job_status === 'FAILED'
                    ? 'status-fail'
                    : 'status-muted'
                }`}
              >
                {overview.last_job_status}
              </span>
            )}
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={loadData} disabled={loading}>
            <RefreshIcon size={14} />
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
          <Link to="/repos" className="btn btn-primary">
            Manage Repos &amp; AI
          </Link>
        </div>
      </div>

      {error && <div className="dashboard-error">{error}</div>}

      {/* KPI Strip */}
      <div className="kpi-grid">
        <Link to="/vulnerabilities" className="kpi-card" style={{ '--kpi-accent': '#4f46e5' }}>
          <span className="kpi-label">Open Vulnerabilities</span>
          <span className="kpi-value">{overview ? overview.open_total : '—'}</span>
          <span className="kpi-meta">
            {overview ? `${overview.open_critical} Critical · ${overview.open_high} High` : 'Loading…'}
          </span>
        </Link>

        <Link to="/vulnerabilities?severity=CRITICAL" className="kpi-card" style={{ '--kpi-accent': '#dc2626' }}>
          <span className="kpi-label">Critical CVEs</span>
          <span className="kpi-value" style={{ color: '#dc2626' }}>
            {overview ? overview.open_critical : '—'}
          </span>
          <span className="kpi-meta">Immediate remediation priority</span>
        </Link>

        <Link to="/vulnerabilities?severity=HIGH" className="kpi-card" style={{ '--kpi-accent': '#ea580c' }}>
          <span className="kpi-label">High CVEs</span>
          <span className="kpi-value" style={{ color: '#ea580c' }}>
            {overview ? overview.open_high : '—'}
          </span>
          <span className="kpi-meta">Across {vulnCount} affected repos</span>
        </Link>

        <Link to="/repos" className="kpi-card" style={{ '--kpi-accent': '#16a34a' }}>
          <span className="kpi-label">Repo Health</span>
          <span className="kpi-value">
            {overview ? `${cleanPct}%` : '—'}
          </span>
          <div className="kpi-bar" aria-hidden="true">
            <div className="kpi-bar-fill" style={{ width: `${cleanPct}%` }} />
          </div>
          <span className="kpi-meta">
            {overview ? `${cleanCount} clean · ${vulnCount} vulnerable of ${tracked}` : 'Loading…'}
          </span>
        </Link>

        <Link to="/remediation" className="kpi-card" style={{ '--kpi-accent': '#0ea5e9' }}>
          <span className="kpi-label">AI Pass Rate</span>
          <span className="kpi-value">
            {overview ? `${overview.ai_pass_rate_pct}%` : '—'}
          </span>
          <span className="kpi-meta">
            {overview
              ? `${overview.ai_pass_count} passed · ${overview.ai_fail_count} failed (${overview.ai_runs_total} runs)`
              : 'Loading…'}
          </span>
        </Link>

        <Link to="/trends" className="kpi-card" style={{ '--kpi-accent': '#8b5cf6' }}>
          <span className="kpi-label">AI Tokens Used</span>
          <span className="kpi-value">
            {overview ? formatCompactNumber(overview.ai_total_tokens) : '—'}
          </span>
          <span className="kpi-meta">
            {overview ? `${(overview.ai_total_tokens || 0).toLocaleString()} total tokens` : 'Loading…'}
          </span>
        </Link>
      </div>

      {/* Charts Row */}
      <div className="grid-main-side">
        <TrendChart data={trends} title="Open Vulnerabilities Over Time" height={290} />
        <SeverityPieChart
          data={overview || {}}
          title="Current Severity Mix"
          onSegmentClick={(sev) => navigate(`/vulnerabilities?severity=${encodeURIComponent(sev)}`)}
        />
      </div>

      {/* Actionable Insights Row */}
      <div className="grid-main-side">
        <div className="panel-card">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">Top Vulnerable Repositories</h3>
              <p className="panel-subtitle">Ranked by Critical &amp; High open findings</p>
            </div>
            <Link to="/repos" className="inline-link" style={{ fontSize: 12 }}>
              View all repos →
            </Link>
          </div>

          {vulnRepos.length === 0 ? (
            <div className="empty-state">
              {loading ? 'Loading repositories…' : 'All tracked repositories are currently clean.'}
            </div>
          ) : (
            <div className="table-region" tabIndex={0} role="region" aria-label="Top vulnerable repositories">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Repository</th>
                    <th>Severity Breakdown</th>
                    <th>AI / PR</th>
                    <th>Scanned</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {vulnRepos.slice(0, 8).map((r) => (
                    <tr key={r.repo_name}>
                      <td>
                        <Link
                          to={`/repos?repo=${encodeURIComponent(r.repo_name)}&tab=settings`}
                          className="inline-link"
                        >
                          {r.repo_name}
                        </Link>
                      </td>
                      <td>
                        <div className="vuln-chips">
                          {r.critical > 0 && <span className="vuln-chip c">C:{r.critical}</span>}
                          {r.high > 0 && <span className="vuln-chip h">H:{r.high}</span>}
                          {r.medium > 0 && <span className="vuln-chip m">M:{r.medium}</span>}
                          {r.low > 0 && <span className="vuln-chip l">L:{r.low}</span>}
                        </div>
                      </td>
                      <td>
                        <div className="dash-ai-cell">
                          {r.ai_status ? (
                            <span
                              className={`status-pill ${
                                r.ai_status === 'PASS' ? 'status-pass' : 'status-fail'
                              }`}
                            >
                              AI: {r.ai_status}
                            </span>
                          ) : r.remediation_action ? (
                            <span className="status-pill status-info">{r.remediation_action}</span>
                          ) : (
                            <span className="muted-text" style={{ fontSize: 12 }}>—</span>
                          )}
                          {r.pr_url && (
                            <a
                              href={r.pr_url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-link"
                              style={{ fontSize: 12 }}
                            >
                              PR <ExternalIcon size={11} />
                            </a>
                          )}
                        </div>
                      </td>
                      <td className="muted-text" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                        {formatRelativeTime(r.last_scan)}
                      </td>
                      <td>
                        <Link
                          to={`/repos?repo=${encodeURIComponent(r.repo_name)}&tab=logs`}
                          className="btn btn-secondary btn-sm"
                        >
                          Logs
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="panel-card">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">Recent AI Remediations</h3>
              <p className="panel-subtitle">Latest Tier-2 OpenCode worker runs</p>
            </div>
            <Link to="/remediation" className="inline-link" style={{ fontSize: 12 }}>
              All runs →
            </Link>
          </div>

          {aiRuns.length === 0 ? (
            <div className="empty-state">No AI remediation runs yet.</div>
          ) : (
            <div className="ai-feed">
              {aiRuns.map((run, idx) => (
                <div key={`${run.repo_name}-${run.timestamp}-${idx}`} className="ai-feed-item">
                  <div className="ai-feed-top">
                    <Link
                      to={`/repos?repo=${encodeURIComponent(run.repo_name)}&tab=logs`}
                      className="inline-link"
                      style={{ fontSize: 13 }}
                    >
                      {run.repo_name}
                    </Link>
                    <span
                      className={`status-pill ${
                        run.status === 'PASS' ? 'status-pass' : 'status-fail'
                      }`}
                    >
                      {run.status}
                    </span>
                  </div>
                  <div className="ai-feed-meta">
                    <span className="tabular-nums">{formatCompactNumber(run.total_tokens)} tokens</span>
                    <span>·</span>
                    <span>{formatRelativeTime(run.timestamp)}</span>
                    {run.model && (
                      <>
                        <span>·</span>
                        <span className="ai-feed-model">{run.model}</span>
                      </>
                    )}
                  </div>
                  <div className="ai-feed-bottom">
                    <div className="vuln-chips">
                      {[
                        { key: 'gate_trivy', label: 'Trivy' },
                        { key: 'gate_build', label: 'Build' },
                        { key: 'gate_security', label: 'Sec' },
                      ].map((g) => {
                        const val = run[g.key];
                        if (!val || val === 'N/A') return null;
                        return (
                          <span
                            key={g.key}
                            className={`status-pill ${val === 'PASS' ? 'status-pass' : 'status-fail'}`}
                            style={{ fontSize: 10, padding: '1px 6px' }}
                          >
                            {g.label}: {val}
                          </span>
                        );
                      })}
                    </div>
                    {run.pr_url && (
                      <a
                        href={run.pr_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-link"
                        style={{ fontSize: 12 }}
                      >
                        PR <ExternalIcon size={11} />
                      </a>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Scanner Executions */}
      <div className="panel-card">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">Recent Scanner Executions</h3>
            <p className="panel-subtitle">Scheduled daily &amp; manual single-repo scan jobs</p>
          </div>
          <Link to="/scans" className="inline-link" style={{ fontSize: 12 }}>
            Scan history →
          </Link>
        </div>
        {executions.length === 0 ? (
          <div className="empty-state">No scanner executions recorded yet.</div>
        ) : (
          <div className="table-region" tabIndex={0} role="region" aria-label="Recent scanner executions">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Job ID</th>
                  <th>Status</th>
                  <th>Started</th>
                  <th>Duration</th>
                  <th>Repos Scanned</th>
                  <th>Vulnerable</th>
                  <th>Vulns Found</th>
                  <th>PRs Created</th>
                  <th>AI Jobs</th>
                </tr>
              </thead>
              <tbody>
                {executions.map((ex) => (
                  <tr key={ex.job_id}>
                    <td className="mono" style={{ fontSize: 12 }}>{ex.job_id}</td>
                    <td>
                      <span
                        className={`status-pill ${
                          ex.status === 'SUCCESS'
                            ? 'status-pass'
                            : ex.status === 'FAILED'
                            ? 'status-fail'
                            : 'status-muted'
                        }`}
                      >
                        {ex.status}
                      </span>
                    </td>
                    <td className="muted-text" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                      {ex.start_time ? new Date(ex.start_time).toLocaleString() : '—'}
                    </td>
                    <td className="tabular-nums">{formatDuration(ex.duration_seconds)}</td>
                    <td className="tabular-nums">{ex.repos_scanned}</td>
                    <td className="tabular-nums">{ex.repos_vulnerable}</td>
                    <td className="tabular-nums">{ex.total_vulnerabilities}</td>
                    <td className="tabular-nums">{ex.prs_created}</td>
                    <td className="tabular-nums">{ex.ai_jobs_spawned}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default Dashboard;
