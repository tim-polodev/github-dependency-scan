import React from 'react';
import './Header.css';

function Header() {
  return (
    <header className="header">
      <div className="header-content">
        <div className="header-title">
          <h1>🔍 Dependency Check Dashboard</h1>
          <p>Real-time Vulnerability Monitoring</p>
        </div>
        <div className="header-actions">
          <span className="version">v1.0</span>
        </div>
      </div>
    </header>
  );
}

export default Header;
