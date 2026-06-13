import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import './Sidebar.css';

function Sidebar() {
  const location = useLocation();

  const navItems = [
    { path: '/', label: '📊 Dashboard', icon: 'dashboard' },
    { path: '/scans', label: '🔎 Scans', icon: 'scans' },
    { path: '/vulnerabilities', label: '⚠️ Vulnerabilities', icon: 'vulnerabilities' },
    { path: '/remediation', label: '✅ Remediation', icon: 'remediation' },
    { path: '/trends', label: '📈 Trends', icon: 'trends' },
  ];

  return (
    <aside className="sidebar">
      <nav className="sidebar-nav">
        {navItems.map((item) => (
          <Link
            key={item.path}
            to={item.path}
            className={`nav-item ${location.pathname === item.path ? 'active' : ''}`}
            title={item.label}
          >
            <span className="nav-icon">{item.label.split(' ')[0]}</span>
            <span className="nav-label">{item.label.split(' ').slice(1).join(' ')}</span>
          </Link>
        ))}
      </nav>
    </aside>
  );
}

export default Sidebar;
