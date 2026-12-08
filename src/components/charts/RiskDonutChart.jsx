import React from 'react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';

const LIGHT_RISK_COLORS = {
  'High Risk': '#DC3545',
  'Medium Risk': '#F59E0B',
  'Low Risk': '#198754',
};

export function RiskDonutChart({ data }) {
  const highRiskEntry = data.find((r) => r.name === 'High Risk');

  return (
    <div className="h-[225px] flex flex-col sm:flex-row items-center justify-between gap-4 bg-white">
      <div className="relative w-[185px] h-[185px] shrink-0">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={data}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="50%"
              innerRadius={56}
              outerRadius={82}
              paddingAngle={2.5}
              startAngle={90}
              endAngle={-270}
              stroke="none"
            >
              {data.map((entry) => (
                <Cell key={entry.name} fill={LIGHT_RISK_COLORS[entry.name] || entry.color} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: '#FFFFFF',
                borderColor: '#3478D5',
                borderRadius: '10px',
                fontSize: '12px',
                color: '#17365D',
              }}
              formatter={(value) => [`${value}%`, 'Share']}
            />
          </PieChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
          <span className="text-[24px] font-bold text-[#17365D] leading-none">
            {highRiskEntry?.value}%
          </span>
          <span className="text-[11px] font-medium text-[#64748B] mt-1">High Risk</span>
        </div>
      </div>

      <div className="flex-1 w-full space-y-3 pr-1">
        {data.map((item) => {
          const dotColor = LIGHT_RISK_COLORS[item.name] || item.color;
          return (
            <div
              key={item.name}
              className="flex items-center justify-between gap-3 px-3 py-2 rounded-lg bg-[#EAF3FF]/60 border border-[#3478D5]/40"
            >
              <div className="flex items-center gap-2.5">
                <span
                  className="w-2.5 h-2.5 rounded-full shrink-0"
                  style={{ backgroundColor: dotColor }}
                />
                <span className="text-[13px] font-medium text-[#17365D]">{item.name}</span>
              </div>
              <span className="text-[13.5px] font-bold text-[#17365D] tabular-nums">
                {item.value}%
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
