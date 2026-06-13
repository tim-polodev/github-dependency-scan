import React from 'react';
import { useScans } from '../hooks/useApi';

function Scans({ showNotification }) {
  const { data, loading, error } = useScans(20);

  return (
    <div>
      <h2>Scans</h2>
      {loading && <p>Loading scans...</p>}
      {error && <p className="error">{error}</p>}
      {data && (
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr style={{ borderBottom: '1px solid #ccc' }}>
              <th style={{ textAlign: 'left', padding: '10px' }}>Repository</th>
              <th style={{ textAlign: 'left', padding: '10px' }}>Timestamp</th>
              <th style={{ textAlign: 'left', padding: '10px' }}>Duration</th>
              <th style={{ textAlign: 'left', padding: '10px' }}>Vulnerabilities</th>
            </tr>
          </thead>
          <tbody>
            {data.map((scan) => (
              <tr key={scan.scan_id} style={{ borderBottom: '1px solid #eee' }}>
                <td style={{ padding: '10px' }}>{scan.repository}</td>
                <td style={{ padding: '10px' }}>{new Date(scan.timestamp).toLocaleString()}</td>
                <td style={{ padding: '10px' }}>{scan.duration_seconds}s</td>
                <td style={{ padding: '10px' }}>{scan.total_vulnerabilities}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export default Scans;
