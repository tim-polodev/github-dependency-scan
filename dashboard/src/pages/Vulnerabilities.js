import React, { useState, useCallback } from 'react';
import { useVulnerabilities } from '../hooks/useApi';
import './Vulnerabilities.css';

const SEVERITY_COLORS = {
  CRITICAL: '#e74c3c',
  HIGH: '#f39c12',
  MEDIUM: '#f1c40f',
  LOW: '#27ae60',
};

function Vulnerabilities({ showNotification }) {
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');
  const [repoName, setRepoName] = useState('');
  const [page, setPage] = useState(0);
  const limit = 30;

  const { data, loading, error, refetch } = useVulnerabilities(
    severity || null,
    limit,
    page * limit,
    search || null,
    repoName || null
  );

  const handleFilter = useCallback(() => {
    setPage(0);
    refetch();
  }, [refetch]);

  const totalPages = data ? Math.ceil(data.total / limit) : 0;

  return (
    <div className="vulnerabilities-page">
      <h2>Vulnerabilities</h2>

      {/* Filters */}
      <div className="filters-bar">
        <select
          value={severity}
          onChange={e => { setSeverity(e.target.value); setPage(0); }}
          className="filter-select"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>

        <input
          type="text"
          placeholder="Search CVE or dependency..."
          value={search}
          onChange={e => { setSearch(e.target.value); setPage(0); }}
          className="filter-input"
        />

        <input
          type="text"
          placeholder="Repo name..."
          value={repoName}
          onChange={e => { setRepoName(e.target.value); setPage(0); }}
          className="filter-input"
        />
      </div>

      {/* Loading / Error */}
      {loading && <p className="loading-msg">Loading vulnerabilities...</p>}
      {error && <p className="error-msg">{error}</p>}

      {/* Table */}
      {data && data.vulnerabilities && data.vulnerabilities.length > 0 && (
        <>
          <div className="results-info">
            Showing {data.offset + 1}–{Math.min(data.offset + data.vulnerabilities.length, data.total)} of {data.total}
          </div>

          <table className="vuln-table">
            <thead>
              <tr>
                <th>CVE / Advisory</th>
                <th>Dependency</th>
                <th>Severity</th>
                <th>CVSS</th>
                <th>Repository</th>
                <th>Detected</th>
              </tr>
            </thead>
            <tbody>
              {data.vulnerabilities.map((vuln) => (
                <tr key={vuln.vulnerability_id}>
                  <td className="cve-cell" title={vuln.description}>
                    {vuln.cve}
                  </td>
                  <td className="dep-cell">{vuln.dependency}</td>
                  <td>
                    <span
                      className="severity-badge"
                      style={{
                        backgroundColor: SEVERITY_COLORS[vuln.severity] || '#999',
                      }}
                    >
                      {vuln.severity}
                    </span>
                  </td>
                  <td className="cvss-cell">
                    {vuln.cvssv3_score > 0 ? vuln.cvssv3_score.toFixed(1) : '—'}
                  </td>
                  <td className="repo-cell">{vuln.repo_name}</td>
                  <td className="date-cell">
                    {vuln.detected_at
                      ? new Date(vuln.detected_at).toLocaleDateString()
                      : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {/* Pagination */}
          {totalPages > 1 && (
            <div className="pagination">
              <button
                disabled={page === 0}
                onClick={() => setPage(p => p - 1)}
              >
                ← Prev
              </button>
              <span className="page-info">
                Page {page + 1} of {totalPages}
              </span>
              <button
                disabled={page >= totalPages - 1}
                onClick={() => setPage(p => p + 1)}
              >
                Next →
              </button>
            </div>
          )}
        </>
      )}

      {/* Empty state */}
      {data && data.vulnerabilities && data.vulnerabilities.length === 0 && !loading && (
        <p className="empty-msg">No vulnerabilities found matching your filters.</p>
      )}
    </div>
  );
}

export default Vulnerabilities;
