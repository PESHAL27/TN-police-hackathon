import React from 'react';

export function RiskDotStatus({ level }) {
  const styles = {
    Critical: { dot: 'bg-[#DC3545]', text: 'text-[#DC3545]' },
    High: { dot: 'bg-[#DC3545]', text: 'text-[#DC3545]' },
    Medium: { dot: 'bg-[#F59E0B]', text: 'text-[#B45309]' },
    Low: { dot: 'bg-[#198754]', text: 'text-[#198754]' },
  };
  const current = styles[level] || styles.Low;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${current.text}`}>
      <span className={`w-2 h-2 rounded-full ${current.dot}`} />
      {level}
    </span>
  );
}

export function RiskScoreText({ score, level }) {
  const color =
    level === 'Critical' || level === 'High' || score >= 80
      ? 'text-[#DC3545]'
      : level === 'Medium' || score >= 50
      ? 'text-[#B45309]'
      : 'text-[#198754]';

  return <span className={`text-xs font-semibold tabular-nums ${color}`}>{score}%</span>;
}

export function AgentStatusBadge({ status }) {
  const styles = {
    Running: 'bg-[#198754]/10 text-[#198754] border-[#198754]/40',
    Completed: 'bg-[#EAF3FF] text-[#1765C5] border-[#3478D5]/50',
    Idle: 'bg-[#F1F5F9] text-[#475569] border-[#CBD5E1]',
    Failed: 'bg-[#DC3545]/10 text-[#DC3545] border-[#DC3545]/40',
    'Awaiting Review': 'bg-[#F59E0B]/15 text-[#B45309] border-[#F59E0B]/40',
  };

  return (
    <span
      className={`inline-flex items-center justify-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border whitespace-nowrap ${
        styles[status] || styles.Idle
      }`}
    >
      {status}
    </span>
  );
}

export function PillBadge({ children, variant = 'blue' }) {
  const variants = {
    blue: 'bg-[#EAF3FF] text-[#1765C5] border-[#3478D5]/50',
    green: 'bg-[#198754]/10 text-[#198754] border-[#198754]/40',
    amber: 'bg-[#F59E0B]/15 text-[#B45309] border-[#F59E0B]/40',
    red: 'bg-[#DC3545]/10 text-[#DC3545] border-[#DC3545]/40',
    slate: 'bg-[#F1F5F9] text-[#475569] border-[#CBD5E1]',
  };

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-medium border whitespace-nowrap ${
        variants[variant] || variants.blue
      }`}
    >
      {children}
    </span>
  );
}
