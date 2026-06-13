import React from 'react';
import { PieChart, Pie, Cell, Legend, Tooltip, ResponsiveContainer } from 'recharts';
import './SeverityPieChart.css';

function SeverityPieChart({ data, onSegmentClick }) {
  const chartData = [
    { name: 'Critical', value: data.critical, fill: '#e74c3c' },
    { name: 'High', value: data.high, fill: '#f39c12' },
    { name: 'Medium', value: data.medium, fill: '#f1c40f' },
    { name: 'Low', value: data.low, fill: '#27ae60' },
  ].filter(item => item.value > 0);

  const handleClick = (entry) => {
    if (onSegmentClick) {
      onSegmentClick(entry.name.toUpperCase());
    }
  };

  return (
    <div className="chart-container">
      <h3>Vulnerability Distribution</h3>
      <ResponsiveContainer width="100%" height={300}>
        <PieChart>
          <Pie
            data={chartData}
            cx="50%"
            cy="50%"
            labelLine={false}
            label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
            outerRadius={80}
            fill="#8884d8"
            dataKey="value"
            onClick={handleClick}
          >
            {chartData.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.fill} />
            ))}
          </Pie>
          <Tooltip formatter={(value) => `${value} vulnerabilities`} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}

export default SeverityPieChart;
