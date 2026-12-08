import React from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

export function InvestigationTrendChart({ data, height = 225 }) {
  return (
    <div style={{ height }} className="w-full bg-white">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 10, right: 12, left: -14, bottom: 0 }}>
          <defs>
            <linearGradient id="cmdComplaintsFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#0EA5E9" stopOpacity={0.18} />
              <stop offset="95%" stopColor="#0EA5E9" stopOpacity={0.01} />
            </linearGradient>
            <linearGradient id="cmdInvestigatedFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#1765C5" stopOpacity={0.18} />
              <stop offset="95%" stopColor="#1765C5" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="#DCE8FA" strokeDasharray="3 3" />
          <XAxis
            dataKey="label"
            tick={{ fill: '#17365D', fontSize: 11.5 }}
            axisLine={{ stroke: '#CBDDF7' }}
            tickLine={false}
          />
          <YAxis
            tick={{ fill: '#64748B', fontSize: 11.5 }}
            axisLine={{ stroke: '#CBDDF7' }}
            tickLine={false}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: '#FFFFFF',
              borderColor: '#3478D5',
              borderRadius: '10px',
              fontSize: '12px',
              color: '#17365D',
              boxShadow: '0 4px 12px rgba(16,43,82,0.1)',
            }}
          />
          <Area
            type="monotone"
            dataKey="complaints"
            name="Complaints Received"
            stroke="#0EA5E9"
            strokeWidth={2}
            fill="url(#cmdComplaintsFill)"
            dot={{ r: 3.5, fill: '#0EA5E9', stroke: '#FFFFFF', strokeWidth: 1.5 }}
          />
          <Area
            type="monotone"
            dataKey="investigated"
            name="Investigations Processed"
            stroke="#1765C5"
            strokeWidth={2.2}
            fill="url(#cmdInvestigatedFill)"
            dot={{ r: 3.5, fill: '#1765C5', stroke: '#FFFFFF', strokeWidth: 1.5 }}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
