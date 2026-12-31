import React, { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import api from '../api/client';
import { ExternalIcon, RefreshIcon } from '../components/Icons';
import { formatRelativeTime, getAdvisoryUrl } from '../utils/formatters';
import './Vulnerabilities.css';

const SEVERITIES = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const PAGE_SIZE = 30;

function cvssClass(score) {
  if (score >= 9.0) return 'cvss-crit';
  if (score >= 7.0) return 'cvss-high';
  if (score >= 4.0) return 'cvss-med';
  if (score > 0) return 'cvss-low';
  return 'cvss-none';
}

function Vulnerabilities({ showNotification }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const [mode, setMode] = useState('current'); // 'current' | 'history'
  const [severity, setSeverity] = useState((searchParams.get('severity') || '').toUpperCase());
  const [search, setSearch] = useState('');
  const [repoName, setRepoName] = useState(searchParams.get('repo') || '');
  const [page, setPage] = useState(0);

  const [currentItems, setCurrentItems] = useState([]);
  const [historyData, setHistoryData] = useState({ vulnerabilities: [], total: 0 });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const sevParam = (searchParams.get('severity') || '').toUpperCase();
    const repoParam = searchParams.get('repo') || '';
    setSeverity(sevParam);
    setRepoName(repoParam);
    setPage(0);
  }, [searchParams]);

  const loadCurrent = () => {
    setLoading(true);
    setError('');
    api
      .getCurrentVulnerabilities(null, null, 1000)
      .then((res) => setCurrentItems(res.data?.vulnerabilities || []))
      .catch((err) => {
        const msg = err.response?.data?.detail || err.message || 'Failed to fetch current vulnerabilities';
        setError(msg);
        showNotification?.(msg, 'error');
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    if (mode !== 'current') return;
    loadCurrent();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode]);

  useEffect(() => {
    if (mode !== 'history') return;
    let active = true;
    setLoading(true);
    setError('');
    api
      .getVulnerabilities(severity || null, PAGE_SIZE, page * PAGE_SIZE, search || null, repoName || null)
      .then((res) => {
        if (active) setHistoryData(res.data || { vulnerabilities: [], total: 0 });
      })
      .catch((err) => {
        if (!active) return;
        const msg = err.response?.data?.detail || err.message || 'Failed to fetch vulnerability history';
        setError(msg);
        showNotification?.(msg, 'error');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [mode, severity, page, search, repoName, showNotification]);

  const filteredCurrent = useMemo(() => {
    const q = search.trim().toLowerCase();
    const repoQ = repoName.trim().toLowerCase();
    return currentItems.filter((v) => {
      if (severity && String(v.severity || '').toUpperCase() !== severity) return false;
      if (repoQ && !String(v.repo_name || '').toLowerCase().includes(repoQ)) return false;
      if (q) {
        const hay = `${v.cve || ''} ${v.dependency || ''} ${v.description || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [currentItems, severity, search, repoName]);

  const currentCounts = useMemo(() => {
    const counts = { ALL: currentItems.length, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    currentItems.forEach((v) => {
      const s = String(v.severity || '').toUpperCase();
      if (s in counts) counts[s] += 1;
    });
    return counts;
  }, [currentItems]);

  const totalCount = mode === 'current' ? filteredCurrent.length : historyData.total || 0;
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE));
  const rows =
    mode === 'current'
      ? filteredCurrent.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE)
      : historyData.vulnerabilities || [];

  const handleSeverityChange = (nextSev) => {
    setSeverity(nextSev);
    setPage(0);
    const next = {};
    if (nextSev) next.severity = nextSev;
    if (repoName) next.repo = repoName;
    setSearchParams(next);
  };

  return (
    <div className="page-shell">
      <div className="page-header">
        <div>
          <h2 className="page-title">Vulnerabilities</h2>
          <p className="page-subtitle">
            {mode === 'current'
              ? 'Deduplicated active open findings from the latest scan of each repository.'
              : 'All historical vulnerability records across past scans.'}
          </p>
        </div>
        <div className="page-actions">
          <div className="segmented" role="group" aria-label="Vulnerability view mode">
            <button
              type="button"
              aria-pressed={mode === 'current'}
              onClick={() => { setMode('current'); setPage(0); }}
            >
              Current Open ({currentItems.length})
            </button>
            <button
              type="button"
              aria-pressed={mode === 'history'}
              onClick={() => { setMode('history'); setPage(0); }}
            >
              All History
            </button>
          </div>
          {mode === 'current' && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={loadCurrent} disabled={loading}>
              <RefreshIcon size={13} /> Refresh
            </button>
          )}
        </div>
      </div>

      <div className="panel-card">
        <div className="vuln-toolbar">
          <div className="sev-filter-group" role="group" aria-label="Filter by severity">
            {SEVERITIES.map((s) => {
              const active = severity === s;
              const label = s || 'All';
              const count = mode === 'current' ? currentCounts[s || 'ALL'] : null;
              return (
                <button
                  key={label}
                  type="button"
                  className={`sev-filter-pill ${active ? 'active' : ''} ${s ? s.toLowerCase() : 'all'}`}
                  aria-pressed={active}
                  onClick={() => handleSeverityChange(s)}
                >
                  {label}
                  {count != null && <span className="tabular-nums"> ({count})</span>}
                </button>
              );
            })}
          </div>

          <div className="vuln-inputs">
            <input
              type="search"
              className="ui-input"
              placeholder="Search CVE, package, description…"
              value={search}
              onChange={(e) => { setSearch(e.target.value); setPage(0); }}
              aria-label="Search vulnerabilities"
            />
            <input
              type="search"
              className="ui-input"
              placeholder="Filter repo…"
              value={repoName}
              onChange={(e) => { setRepoName(e.target.value); setPage(0); }}
              aria-label="Filter repository"
            />
          </div>
        </div>

        {error && <div className="dashboard-error" style={{ marginBottom: 12 }}>{error}</div>}

        {loading && rows.length === 0 ? (
          <div className="empty-state">Loading vulnerabilities…</div>
        ) : rows.length === 0 ? (
          <div className="empty-state">No vulnerabilities found matching your filters.</div>
        ) : (
          <>
            <div className="results-meta">
              Showing {page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, totalCount)} of{' '}
              <strong>{totalCount}</strong> findings
            </div>

            <div className="table-region" tabIndex={0} role="region" aria-label="Vulnerabilities table">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Advisory</th>
                    <th>Package</th>
                    <th>Severity</th>
                    <th>CVSS</th>
                    <th>Repository</th>
                    <th>Description</th>
                    <th>Detected</th>
                    <th>Logs</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((vuln, idx) => {
                    const advisoryUrl = getAdvisoryUrl(vuln.cve);
                    const sev = String(vuln.severity || 'UNKNOWN').toUpperCase();
                    const score = Number(vuln.cvssv3_score || 0);
                    const detected = vuln.last_scan || vuln.detected_at || '';
                    return (
                      <tr key={vuln.vulnerability_id || `${vuln.repo_name}-${vuln.cve}-${idx}`}>
                        <td className="mono" style={{ whiteSpace: 'nowrap', fontSize: 12 }}>
                          {advisoryUrl ? (
                            <a href={advisoryUrl} target="_blank" rel="noopener noreferrer" className="inline-link">
                              {vuln.cve} <ExternalIcon size={11} />
                            </a>
                          ) : (
                            vuln.cve || '—'
                          )}
                        </td>
                        <td className="mono dep-cell" title={vuln.dependency}>
                          {vuln.dependency || '—'}
                        </td>
                        <td>
                          <span className={`sev-badge ${sev.toLowerCase()}`}>{sev}</span>
                        </td>
                        <td>
                          <span className={`cvss-pill tabular-nums ${cvssClass(score)}`}>
                            {score > 0 ? score.toFixed(1) : '—'}
                          </span>
                        </td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <Link
                            to={`/repos?repo=${encodeURIComponent(vuln.repo_name)}&tab=settings`}
                            className="inline-link"
                            style={{ fontSize: 12.5 }}
                          >
                            {vuln.repo_name}
                          </Link>
                        </td>
                        <td className="desc-cell" title={vuln.description}>
                          {vuln.description || '—'}
                        </td>
                        <td className="muted-text" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                          {detected ? formatRelativeTime(detected) : '—'}
                        </td>
                        <td>
                          <Link
                            to={`/repos?repo=${encodeURIComponent(vuln.repo_name)}&tab=logs`}
                            className="btn btn-secondary btn-sm"
                          >
                            Logs
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {totalPages > 1 && (
              <div className="pagination">
                <span className="page-info">
                  Page {page + 1} of {totalPages}
                </span>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={page === 0}
                    onClick={() => setPage((p) => p - 1)}
                  >
                    ← Prev
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={page >= totalPages - 1}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next →
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

export default Vulnerabilities;
