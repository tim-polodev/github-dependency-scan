import React from 'react';
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from 'recharts';
import './SeverityPieChart.css';

const ITEMS = [
  { key: 'critical', name: 'Critical', color: '#dc2626' },
  { key: 'high', name: 'High', color: '#ea580c' },
  { key: 'medium', name: 'Medium', color: '#d97706' },
  { key: 'low', name: 'Low', color: '#16a34a' },
];

function SeverityPieChart({ data, title = 'Severity Distribution', onSegmentClick }) {
  const values = {
    critical: Number(data?.critical ?? data?.open_critical ?? 0),
    high: Number(data?.high ?? data?.open_high ?? 0),
    medium: Number(data?.medium ?? data?.open_medium ?? 0),
    low: Number(data?.low ?? data?.open_low ?? 0),
  };
  const total = values.critical + values.high + values.medium + values.low;
  const chartData = ITEMS.map((item) => ({
    ...item,
    value: values[item.key],
  })).filter((entry) => entry.value > 0);

  return (
    <div className="panel-card donut-panel">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">{title}</h3>
          <p className="panel-subtitle">Click a severity to filter open findings</p>
        </div>
      </div>

      {total === 0 ? (
        <div className="empty-state">No open vulnerabilities detected.</div>
      ) : (
        <div className="donut-layout">
          <div className="donut-chart-wrap">
            <ResponsiveContainer width="100%" height={220}>
              <PieChart>
                <Pie
                  data={chartData}
                  cx="50%"
                  cy="50%"
                  innerRadius={62}
                  outerRadius={88}
                  paddingAngle={2}
                  dataKey="value"
                  stroke="none"
                  onClick={(entry) => onSegmentClick && onSegmentClick(entry.name.toUpperCase())}
                  style={{ cursor: onSegmentClick ? 'pointer' : 'default' }}
                >
                  {chartData.map((entry) => (
                    <Cell key={entry.key} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  formatter={(value, name) => [`${value} (${((value / total) * 100).toFixed(1)}%)`, name]}
                  contentStyle={{
                    borderRadius: 8,
                    border: '1px solid #e2e8f0',
                    boxShadow: '0 4px 12px rgba(15,23,42,0.08)',
                    fontSize: 12,
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="donut-center">
              <div className="donut-center-value tabular-nums">{total}</div>
              <div className="donut-center-label">Open</div>
            </div>
          </div>

          <ul className="donut-legend">
            {ITEMS.map((item) => {
              const count = values[item.key];
              const pct = total > 0 ? ((count / total) * 100).toFixed(1) : '0.0';
              return (
                <li key={item.key}>
                  <button
                    type="button"
                    className="donut-legend-btn"
                    onClick={() => onSegmentClick && onSegmentClick(item.name.toUpperCase())}
                    disabled={!onSegmentClick || count === 0}
                  >
                    <span className="donut-legend-left">
                      <span className="donut-dot" style={{ background: item.color }} />
                      <span>{item.name}</span>
                    </span>
                    <span className="donut-legend-right tabular-nums">
                      <strong>{count}</strong>
                      <span className="donut-pct">{pct}%</span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}

export default SeverityPieChart;
