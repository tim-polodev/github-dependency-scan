import React from 'react';
import { useScans } from '../hooks/useApi';

function Scans({ showNotification }) {
  const { data, loading, error } = useScans(20);

  return (
    <div>
      <h2>Scans</h2>
      {loading && <p>Loading scans...</p>}
      {error && <p className="error">{error}</p>}
      {Array.isArray(data) && data.length > 0 && (
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr style={{ borderBottom: '1px solid #ccc' }}>
              <th style={{ textAlign: 'left', padding: '10px' }}>Repository</th>
              <th style={{ textAlign: 'left', padding: '10px' }}>Timestamp</th>
              <th style={{ textAlign: 'center', padding: '10px' }}>Vulnerabilities</th>
              <th style={{ textAlign: 'center', padding: '10px' }}>Critical</th>
              <th style={{ textAlign: 'center', padding: '10px' }}>High</th>
              <th style={{ textAlign: 'center', padding: '10px' }}>Medium</th>
              <th style={{ textAlign: 'center', padding: '10px' }}>Low</th>
              <th style={{ textAlign: 'center', padding: '10px' }}>Findings</th>
            </tr>
          </thead>
          <tbody>
            {data.map((scan) => {
              const sb = scan.severity_breakdown || {};
              return (
                <tr key={scan.scan_id} style={{ borderBottom: '1px solid #eee' }}>
                  <td style={{ padding: '10px' }}>{scan.repo_name}</td>
                  <td style={{ padding: '10px' }}>{new Date(scan.timestamp).toLocaleString()}</td>
                  <td style={{ padding: '10px', textAlign: 'center' }}>{scan.total_vulnerabilities}</td>
                  <td style={{ padding: '10px', textAlign: 'center', color: '#e74c3c' }}>{sb.CRITICAL || 0}</td>
                  <td style={{ padding: '10px', textAlign: 'center', color: '#f39c12' }}>{sb.HIGH || 0}</td>
                  <td style={{ padding: '10px', textAlign: 'center', color: '#f1c40f' }}>{sb.MEDIUM || 0}</td>
                  <td style={{ padding: '10px', textAlign: 'center', color: '#27ae60' }}>{sb.LOW || 0}</td>
                  <td style={{ padding: '10px', textAlign: 'center' }}>{scan.findings_count}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {Array.isArray(data) && data.length === 0 && !loading && (
        <p>No scans found.</p>
      )}
    </div>
  );
}

export default Scans;
