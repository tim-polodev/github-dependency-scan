import React, { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import api from '../api/client';
import './Header.css';

const ROUTE_TITLES = {
  '/': { title: 'Security Overview', subtitle: 'Current vulnerability posture & AI remediation telemetry' },
  '/repos': { title: 'Repos & AI Agents', subtitle: 'Centralized settings, AGENTS.md, stage logs & manual PRs' },
  '/scans': { title: 'Scan History', subtitle: 'Daily scanner runs and per-repository Trivy snapshots' },
  '/vulnerabilities': { title: 'Vulnerabilities', subtitle: 'Active open CVEs and historical scan findings' },
  '/remediation': { title: 'AI Remediation', subtitle: 'Tier-2 OpenCode execution status, gates & PRs' },
  '/trends': { title: 'Trends & Analytics', subtitle: 'Vulnerability trajectories, token usage & risk breakdown' },
};

function Header() {
  const location = useLocation();
  const [health, setHealth] = useState({ status: 'checking', mongodb: 'checking' });

  useEffect(() => {
    let active = true;
    const check = () => {
      api
        .health()
        .then((res) => {
          if (active) setHealth(res.data || { status: 'healthy', mongodb: 'connected' });
        })
        .catch(() => {
          if (active) setHealth({ status: 'degraded', mongodb: 'disconnected' });
        });
    };
    check();
    const timer = setInterval(check, 30000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  const meta = ROUTE_TITLES[location.pathname] || ROUTE_TITLES['/'];
  const isHealthy = health.status === 'healthy' && health.mongodb === 'connected';

  return (
    <header className="topbar">
      <div className="topbar-left">
        <span className="topbar-title">{meta.title}</span>
        <span className="topbar-sep">/</span>
        <span className="topbar-subtitle">{meta.subtitle}</span>
      </div>
      <div className="topbar-right">
        <span className={`health-pill ${isHealthy ? 'ok' : health.status === 'checking' ? 'pending' : 'bad'}`}>
          <span className="health-dot" />
          {isHealthy
            ? 'API & MongoDB Healthy'
            : health.status === 'checking'
            ? 'Checking…'
            : 'Service Degraded'}
        </span>
        {location.pathname !== '/repos' && (
          <Link to="/repos" className="btn btn-secondary btn-sm">
            Repos &amp; AI
          </Link>
        )}
      </div>
    </header>
  );
}

export default Header;
