import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { BugIcon, GridIcon, RepoIcon, ScanIcon, ShieldIcon, SparklesIcon, TrendIcon } from './Icons';
import './Sidebar.css';

const NAV_ITEMS = [
  { path: '/', label: 'Overview', Icon: GridIcon },
  { path: '/repos', label: 'Repos & AI', Icon: RepoIcon },
  { path: '/vulnerabilities', label: 'Vulnerabilities', Icon: BugIcon },
  { path: '/scans', label: 'Scans', Icon: ScanIcon },
  { path: '/remediation', label: 'Remediation', Icon: SparklesIcon },
  { path: '/trends', label: 'Trends', Icon: TrendIcon },
];

function Sidebar() {
  const location = useLocation();

  return (
    <aside className="sidebar">
      <Link to="/" className="sidebar-brand">
        <span className="brand-mark">
          <ShieldIcon size={18} />
        </span>
        <span className="brand-text">
          <span className="brand-name">DepCheck</span>
          <span className="brand-tag">Trivy + AI Guard</span>
        </span>
      </Link>

      <nav className="sidebar-nav" aria-label="Primary navigation">
        {NAV_ITEMS.map(({ path, label, Icon }) => {
          const isActive = location.pathname === path;
          return (
            <Link
              key={path}
              to={path}
              className={`nav-item ${isActive ? 'active' : ''}`}
              aria-current={isActive ? 'page' : undefined}
              title={label}
            >
              <span className="nav-icon">
                <Icon size={18} />
              </span>
              <span className="nav-label">{label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="sidebar-footer">
        <span className="sidebar-version">v2.0 · K8s Ready</span>
      </div>
    </aside>
  );
}

export default Sidebar;
