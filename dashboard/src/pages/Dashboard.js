import React from 'react';
import { useVulnerabilitySummary, useTrends } from '../hooks/useApi';
import SeverityPieChart from '../components/SeverityPieChart';
import TrendChart from '../components/TrendChart';
import './Dashboard.css';

function Dashboard({ showNotification }) {
  const { data: summary, loading: summaryLoading, error: summaryError } = useVulnerabilitySummary();
  const { data: trends, loading: trendsLoading, error: trendsError } = useTrends(30);

  return (
    <div className="dashboard-page">
      <h2>Dashboard Overview</h2>

      <div className="dashboard-grid">
        {/* Summary Cards */}
        <div className="summary-cards">
          {summary ? (
            <>
              <div className="card card-total">
                <div className="card-number">{summary.total}</div>
                <div className="card-label">Total Vulnerabilities</div>
              </div>
              <div className="card card-critical">
                <div className="card-number">{summary.critical}</div>
                <div className="card-label">Critical</div>
              </div>
              <div className="card card-high">
                <div className="card-number">{summary.high}</div>
                <div className="card-label">High</div>
              </div>
              <div className="card card-medium">
                <div className="card-number">{summary.medium}</div>
                <div className="card-label">Medium</div>
              </div>
              <div className="card card-low">
                <div className="card-number">{summary.low}</div>
                <div className="card-label">Low</div>
              </div>
            </>
          ) : summaryLoading ? (
            <div className="loading">Loading summary...</div>
          ) : summaryError ? (
            <div className="error">{summaryError}</div>
          ) : null}
        </div>

        {/* Charts */}
        {summary && <SeverityPieChart data={summary} />}
        {Array.isArray(trends) && trends.length > 0 && <TrendChart data={trends} />}
      </div>
    </div>
  );
}

export default Dashboard;
