import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts';
import api from '../api/client';
import TrendChart from '../components/TrendChart';
import { RefreshIcon } from '../components/Icons';
import { formatCompactNumber, formatDuration, formatShortDate } from '../utils/formatters';

function Trends({ showNotification }) {
  const [trendPoints, setTrendPoints] = useState([]);
  const [tokenPoints, setTokenPoints] = useState([]);
  const [vulnRepos, setVulnRepos] = useState([]);
  const [executions, setExecutions] = useState([]);
  const [loading, setLoading] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [trRes, tokRes, rpRes, exRes] = await Promise.all([
        api.getPostureTrends(),
        api.getAiTokenTrends(),
        api.getPostureRepos(true),
        api.getExecutions(15),
      ]);
      setTrendPoints(trRes.data?.points || []);
      setTokenPoints(tokRes.data?.points || []);
      setVulnRepos(rpRes.data?.repos || []);
      setExecutions(exRes.data?.executions || []);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to load analytics', 'error');
    } finally {
      setLoading(false);
    }
  }, [showNotification]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const tokenChartData = useMemo(
    () =>
      tokenPoints.map((p, idx) => ({
        label: `${formatShortDate(p.timestamp)} #${idx + 1}`,
        repo: p.repo_name,
        status: p.status,
        input_tokens: Number(p.input_tokens || 0),
        output_tokens: Number(p.output_tokens || 0),
        total_tokens: Number(p.total_tokens || 0),
      })),
    [tokenPoints]
  );

  const riskChartData = useMemo(
    () =>
      vulnRepos.slice(0, 10).map((r) => ({
        repo: r.repo_name.includes('/') ? r.repo_name.split('/')[1] : r.repo_name,
        fullName: r.repo_name,
        critical: Number(r.critical || 0),
        high: Number(r.high || 0),
        medium: Number(r.medium || 0),
        low: Number(r.low || 0),
      })),
    [vulnRepos]
  );

  const totalTokens = useMemo(
    () => tokenChartData.reduce((acc, p) => acc + p.total_tokens, 0),
    [tokenChartData]
  );

  const avgDuration = useMemo(() => {
    const valid = executions.filter((e) => Number(e.duration_seconds) > 0);
    if (!valid.length) return 0;
    return valid.reduce((acc, e) => acc + Number(e.duration_seconds), 0) / valid.length;
  }, [executions]);

  return (
    <div className="page-shell">
      <div className="page-header">
        <div>
          <h2 className="page-title">Trends &amp; Analytics</h2>
          <p className="page-subtitle">
            Vulnerability trends, AI remediation token consumption, and repository risk breakdown.
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadData} disabled={loading}>
          <RefreshIcon size={14} /> {loading ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card" style={{ '--kpi-accent': '#4f46e5' }}>
          <span className="kpi-label">Days Tracked</span>
          <span className="kpi-value">{trendPoints.length}</span>
          <span className="kpi-meta">Daily deduplicated posture snapshots</span>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#8b5cf6' }}>
          <span className="kpi-label">Total AI Tokens</span>
          <span className="kpi-value">{formatCompactNumber(totalTokens)}</span>
          <span className="kpi-meta">Across {tokenChartData.length} AI remediation runs</span>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#ea580c' }}>
          <span className="kpi-label">Vulnerable Repos</span>
          <span className="kpi-value">{vulnRepos.length}</span>
          <span className="kpi-meta">With at least 1 open finding</span>
        </div>
        <div className="kpi-card" style={{ '--kpi-accent': '#0ea5e9' }}>
          <span className="kpi-label">Avg Scan Duration</span>
          <span className="kpi-value">{formatDuration(avgDuration)}</span>
          <span className="kpi-meta">Last {executions.length} scanner jobs</span>
        </div>
      </div>

      <TrendChart data={trendPoints} title="Vulnerability Posture History" height={320} />

      <div className="grid-2">
        <div className="panel-card">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">AI Token Usage per Run</h3>
              <p className="panel-subtitle">Input vs. output tokens consumed by OpenCode</p>
            </div>
          </div>
          {tokenChartData.length === 0 ? (
            <div className="empty-state">No AI remediation token telemetry yet.</div>
          ) : (
            <ResponsiveContainer width="100%" height={290}>
              <BarChart data={tokenChartData} margin={{ top: 8, right: 12, left: -4, bottom: 8 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#64748b', fontSize: 11 }} axisLine={{ stroke: '#e2e8f0' }} tickLine={false} />
                <YAxis
                  tick={{ fill: '#64748b', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                  tickFormatter={(v) => formatCompactNumber(v)}
                />
                <Tooltip
                  formatter={(v, name) => [`${Number(v).toLocaleString()} tokens`, name]}
                  labelFormatter={(label, payload) => {
                    const pt = payload?.[0]?.payload;
                    return pt ? `${pt.repo} (${pt.status})` : label;
                  }}
                  contentStyle={{ borderRadius: 8, border: '1px solid #e2e8f0', fontSize: 12 }}
                />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="input_tokens" name="Input Tokens" stackId="t" fill="#4f46e5" radius={[0, 0, 0, 0]} />
                <Bar dataKey="output_tokens" name="Output Tokens" stackId="t" fill="#38bdf8" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="panel-card">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">Risk by Repository</h3>
              <p className="panel-subtitle">Top 10 repositories with open vulnerabilities</p>
            </div>
          </div>
          {riskChartData.length === 0 ? (
            <div className="empty-state">All tracked repositories are clean.</div>
          ) : (
            <ResponsiveContainer width="100%" height={290}>
              <BarChart data={riskChartData} layout="vertical" margin={{ top: 8, right: 16, left: 16, bottom: 8 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" horizontal={false} />
                <XAxis type="number" tick={{ fill: '#64748b', fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
                <YAxis type="category" dataKey="repo" width={120} tick={{ fill: '#334155', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  labelFormatter={(label, payload) => payload?.[0]?.payload?.fullName || label}
                  contentStyle={{ borderRadius: 8, border: '1px solid #e2e8f0', fontSize: 12 }}
                />
                <Legend iconType="circle" wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="critical" name="Critical" stackId="r" fill="#dc2626" />
                <Bar dataKey="high" name="High" stackId="r" fill="#ea580c" />
                <Bar dataKey="medium" name="Medium" stackId="r" fill="#d97706" />
                <Bar dataKey="low" name="Low" stackId="r" fill="#16a34a" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      <div className="panel-card">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">Execution Performance History</h3>
            <p className="panel-subtitle">Duration and throughput of the last {executions.length} scanner runs</p>
          </div>
        </div>
        {executions.length === 0 ? (
          <div className="empty-state">No executions recorded yet.</div>
        ) : (
          <div className="table-region" tabIndex={0} role="region" aria-label="Execution performance history">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Job ID</th>
                  <th>Status</th>
                  <th>Duration</th>
                  <th>Repos Scanned</th>
                  <th>Vulnerable</th>
                  <th>Findings</th>
                  <th>AI Jobs</th>
                  <th>Started</th>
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
                    <td className="tabular-nums">{formatDuration(ex.duration_seconds)}</td>
                    <td className="tabular-nums">{ex.repos_scanned}</td>
                    <td className="tabular-nums">{ex.repos_vulnerable}</td>
                    <td className="tabular-nums">{ex.total_vulnerabilities}</td>
                    <td className="tabular-nums">{ex.ai_jobs_spawned}</td>
                    <td className="muted-text" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                      {ex.start_time ? new Date(ex.start_time).toLocaleString() : '—'}
                    </td>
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

export default Trends;
