import React from 'react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts';

function TrendChart({ data }) {
  return (
    <div className="chart-container">
      <h3>30-Day Vulnerability Trend</h3>
      <ResponsiveContainer width="100%" height={350}>
        <LineChart data={data} margin={{ top: 5, right: 30, left: 0, bottom: 5 }}>
          <CartesianGrid strokeDasharray="3 3" />
          <XAxis dataKey="date" />
          <YAxis />
          <Tooltip />
          <Legend />
          <Line type="monotone" dataKey="critical" stroke="#e74c3c" />
          <Line type="monotone" dataKey="high" stroke="#f39c12" />
          <Line type="monotone" dataKey="medium" stroke="#f1c40f" />
          <Line type="monotone" dataKey="low" stroke="#27ae60" />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export default TrendChart;
