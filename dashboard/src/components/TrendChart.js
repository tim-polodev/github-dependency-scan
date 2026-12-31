import React, { useMemo, useState } from 'react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts';
import { formatShortDate } from '../utils/formatters';

function TrendChart({ data, title = 'Open Vulnerabilities Trend', height = 285 }) {
  const [range, setRange] = useState('30');

  const chartData = useMemo(() => {
    const normalized = (data || []).map((pt) => {
      const rawDate = pt.date || pt.timestamp || '';
      return {
        date: rawDate,
        label: formatShortDate(rawDate),
        critical: Number(pt.critical || 0),
        high: Number(pt.high || 0),
        medium: Number(pt.medium || 0),
        low: Number(pt.low || 0),
        total: Number(pt.total || 0),
        vulnerable_repos: pt.vulnerable_repos != null ? Number(pt.vulnerable_repos) : null,
      };
    });
    if (range === 'all') return normalized;
    const count = parseInt(range, 10);
    return normalized.slice(-count);
  }, [data, range]);

  return (
    <div className="panel-card">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">{title}</h3>
          <p className="panel-subtitle">Deduplicated latest scan per repository each day</p>
        </div>
        <div className="segmented" role="group" aria-label="Trend time range">
          {[
            { id: '14', label: '14d' },
            { id: '30', label: '30d' },
            { id: 'all', label: 'All' },
          ].map((opt) => (
            <button
              key={opt.id}
              type="button"
              aria-pressed={range === opt.id}
              onClick={() => setRange(opt.id)}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {chartData.length === 0 ? (
        <div className="empty-state">No trend data recorded yet.</div>
      ) : (
        <ResponsiveContainer width="100%" height={height}>
          <AreaChart data={chartData} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
            <defs>
              <linearGradient id="gradCrit" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#dc2626" stopOpacity={0.28} />
                <stop offset="95%" stopColor="#dc2626" stopOpacity={0.02} />
              </linearGradient>
              <linearGradient id="gradHigh" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ea580c" stopOpacity={0.24} />
                <stop offset="95%" stopColor="#ea580c" stopOpacity={0.02} />
              </linearGradient>
              <linearGradient id="gradMed" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#d97706" stopOpacity={0.2} />
                <stop offset="95%" stopColor="#d97706" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
            <XAxis
              dataKey="label"
              tick={{ fill: '#64748b', fontSize: 11 }}
              axisLine={{ stroke: '#e2e8f0' }}
              tickLine={false}
              minTickGap={18}
            />
            <YAxis
              tick={{ fill: '#64748b', fontSize: 11 }}
              axisLine={false}
              tickLine={false}
              allowDecimals={false}
            />
            <Tooltip
              contentStyle={{
                borderRadius: 8,
                border: '1px solid #e2e8f0',
                boxShadow: '0 4px 14px rgba(15,23,42,0.09)',
                fontSize: 12,
              }}
              labelFormatter={(label, payload) => {
                const pt = payload?.[0]?.payload;
                const extra = pt?.vulnerable_repos != null ? ` · ${pt.vulnerable_repos} vulnerable repos` : '';
                return `${label}${extra}`;
              }}
            />
            <Legend iconType="circle" wrapperStyle={{ fontSize: 12, paddingTop: 8 }} />
            <Area
              type="monotone"
              dataKey="high"
              name="High"
              stackId="1"
              stroke="#ea580c"
              strokeWidth={2}
              fill="url(#gradHigh)"
            />
            <Area
              type="monotone"
              dataKey="critical"
              name="Critical"
              stackId="1"
              stroke="#dc2626"
              strokeWidth={2}
              fill="url(#gradCrit)"
            />
            <Area
              type="monotone"
              dataKey="medium"
              name="Medium"
              stackId="1"
              stroke="#d97706"
              strokeWidth={1.5}
              fill="url(#gradMed)"
            />
          </AreaChart>
        </ResponsiveContainer>
      )}
    </div>
  );
}

export default TrendChart;
