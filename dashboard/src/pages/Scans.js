import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import api from '../api/client';
import { ExternalIcon, RefreshIcon } from '../components/Icons';
import { formatDuration, getAdvisoryUrl } from '../utils/formatters';

const PAGE_SIZE = 20;

function Scans({ showNotification }) {
  const [executions, setExecutions] = useState([]);
  const [scans, setScans] = useState([]);
  const [repoFilter, setRepoFilter] = useState('');
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);

  const [inspectOpen, setInspectOpen] = useState(false);
  const [inspectData, setInspectData] = useState(null);
  const [inspectLoading, setInspectLoading] = useState(false);
  const dialogRef = useRef(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [exRes, scRes] = await Promise.all([
        api.getExecutions(10),
        api.getScans(PAGE_SIZE, page * PAGE_SIZE, repoFilter.trim() || null),
      ]);
      setExecutions(exRes.data?.executions || []);
      setScans(Array.isArray(scRes.data) ? scRes.data : []);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to load scans', 'error');
    } finally {
      setLoading(false);
    }
  }, [page, repoFilter, showNotification]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (inspectOpen && !dialog.open) {
      dialog.showModal();
    } else if (!inspectOpen && dialog.open) {
      dialog.close();
      dialog.returnValue = '';
    }
  }, [inspectOpen]);

  const handleInspect = async (scanId) => {
    setInspectOpen(true);
    setInspectData(null);
    setInspectLoading(true);
    try {
      const res = await api.getScan(scanId);
      setInspectData(res.data);
    } catch (err) {
      showNotification?.(err.response?.data?.detail || 'Failed to load scan details', 'error');
      setInspectOpen(false);
    } finally {
      setInspectLoading(false);
    }
  };

  return (
    <div className="page-shell">
      <div className="page-header">
        <div>
          <h2 className="page-title">Scan History</h2>
          <p className="page-subtitle">Daily CronJob executions and individual repository Trivy FS snapshots.</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={loadData} disabled={loading}>
            <RefreshIcon size={14} /> {loading ? 'Refreshing…' : 'Refresh'}
          </button>
          <Link to="/repos" className="btn btn-primary">
            Trigger Manual Scan
          </Link>
        </div>
      </div>

      {/* Execution Jobs */}
      <div className="panel-card">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">Recent Scanner Executions</h3>
            <p className="panel-subtitle">End-to-end scanner job runs with duration and remediation counters</p>
          </div>
        </div>
        {executions.length === 0 ? (
          <div className="empty-state">No scanner executions found.</div>
        ) : (
          <div className="table-region" tabIndex={0} role="region" aria-label="Scanner executions">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Job ID</th>
                  <th>Status</th>
                  <th>Started</th>
                  <th>Duration</th>
                  <th>Scanned</th>
                  <th>Vulnerable</th>
                  <th>Vulns</th>
                  <th>PRs</th>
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

      {/* Per-Repo Scans */}
      <div className="panel-card">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">Per-Repository Scans</h3>
            <p className="panel-subtitle">Inspect Trivy findings or jump straight to stage logs</p>
          </div>
          <input
            type="search"
            className="ui-input"
            placeholder="Filter repository…"
            value={repoFilter}
            onChange={(e) => { setRepoFilter(e.target.value); setPage(0); }}
            aria-label="Filter repository scans"
          />
        </div>

        {loading && scans.length === 0 ? (
          <div className="empty-state">Loading scans…</div>
        ) : scans.length === 0 ? (
          <div className="empty-state">No scan records match your filter.</div>
        ) : (
          <>
            <div className="table-region" tabIndex={0} role="region" aria-label="Per-repository scans">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Repository</th>
                    <th>Timestamp</th>
                    <th>Total</th>
                    <th>Breakdown</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((scan) => {
                    const sb = scan.severity_breakdown || {};
                    const total = scan.total_vulnerabilities || 0;
                    return (
                      <tr key={scan.scan_id}>
                        <td>
                          <Link
                            to={`/repos?repo=${encodeURIComponent(scan.repo_name)}&tab=settings`}
                            className="inline-link"
                          >
                            {scan.repo_name}
                          </Link>
                        </td>
                        <td className="muted-text" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                          {scan.timestamp ? new Date(scan.timestamp).toLocaleString() : '—'}
                        </td>
                        <td className="tabular-nums"><strong>{total}</strong></td>
                        <td>
                          {total === 0 ? (
                            <span className="vuln-chip clean">Clean</span>
                          ) : (
                            <div className="vuln-chips">
                              {sb.CRITICAL > 0 && <span className="vuln-chip c">C:{sb.CRITICAL}</span>}
                              {sb.HIGH > 0 && <span className="vuln-chip h">H:{sb.HIGH}</span>}
                              {sb.MEDIUM > 0 && <span className="vuln-chip m">M:{sb.MEDIUM}</span>}
                              {sb.LOW > 0 && <span className="vuln-chip l">L:{sb.LOW}</span>}
                            </div>
                          )}
                        </td>
                        <td>
                          <div style={{ display: 'flex', gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => handleInspect(scan.scan_id)}
                            >
                              Findings ({scan.findings_count})
                            </button>
                            <Link
                              to={`/repos?repo=${encodeURIComponent(scan.repo_name)}&tab=logs`}
                              className="btn btn-secondary btn-sm"
                            >
                              Stage Logs
                            </Link>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="pagination">
              <span className="page-info">Page {page + 1}</span>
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
                  disabled={scans.length < PAGE_SIZE}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next →
                </button>
              </div>
            </div>
          </>
        )}
      </div>

      {/* Inspect Findings Modal */}
      <dialog
        ref={dialogRef}
        className="repo-modal"
        aria-labelledby="inspect-scan-title"
        onClose={() => {
          if (dialogRef.current) dialogRef.current.returnValue = '';
          setInspectOpen(false);
        }}
      >
        <div className="repo-modal-body">
          <h1 id="inspect-scan-title" className="repo-modal-title">
            Scan Findings {inspectData?.repo_name ? `— ${inspectData.repo_name}` : ''}
          </h1>
          <p className="repo-modal-subtitle">
            {inspectData?.timestamp ? new Date(inspectData.timestamp).toLocaleString() : 'Loading details…'}
          </p>

          {inspectLoading ? (
            <div className="empty-state">Loading scan findings…</div>
          ) : (inspectData?.findings || []).length === 0 ? (
            <div className="empty-state">No vulnerabilities recorded in this scan.</div>
          ) : (
            <div className="table-region" style={{ maxHeight: 400 }} tabIndex={0} role="region" aria-label="Scan findings list">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Advisory</th>
                    <th>Severity</th>
                    <th>CVSS</th>
                    <th>Package</th>
                  </tr>
                </thead>
                <tbody>
                  {(inspectData?.findings || []).map((f, idx) => {
                    const url = getAdvisoryUrl(f.cve);
                    const sev = String(f.severity || 'UNKNOWN').toUpperCase();
                    return (
                      <tr key={`${f.cve}-${idx}`}>
                        <td className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                          {url ? (
                            <a href={url} target="_blank" rel="noopener noreferrer" className="inline-link">
                              {f.cve} <ExternalIcon size={11} />
                            </a>
                          ) : (
                            f.cve
                          )}
                        </td>
                        <td>
                          <span className={`sev-badge ${sev.toLowerCase()}`}>{sev}</span>
                        </td>
                        <td className="tabular-nums">
                          {Number(f.cvssv3_score) > 0 ? Number(f.cvssv3_score).toFixed(1) : '—'}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>{f.dependency}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          <div className="repo-modal-actions">
            {inspectData?.repo_name && (
              <Link
                to={`/repos?repo=${encodeURIComponent(inspectData.repo_name)}&tab=logs`}
                className="btn btn-secondary"
              >
                Open Stage Logs
              </Link>
            )}
            <button
              type="button"
              className="btn btn-primary"
              autoFocus
              onClick={() => setInspectOpen(false)}
            >
              Close
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
}

export default Scans;
