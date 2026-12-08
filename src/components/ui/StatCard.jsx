import React from 'react';
import { ArrowDown, ArrowUp } from 'lucide-react';

export function StatCard({
  title,
  value,
  change,
  trend = 'up',
  icon: Icon,
  accentClass = 'text-[#1765C5] bg-[#DCEAF9] border-[#B7D0EC]',
}) {
  const isUp = trend === 'up';

  return (
    <div className="cp-panel px-4 py-3.5 flex items-center gap-3.5 hover:border-[#1765C5] transition-colors">
      <div
        className={`w-10 h-10 rounded-full border ${accentClass} flex items-center justify-center shrink-0`}
      >
        <Icon className="w-5 h-5" />
      </div>

      <div className="flex-1 min-w-0">
        <p className="text-[12px] font-medium text-[#64748B] truncate">{title}</p>
        <div className="flex items-baseline justify-between gap-2 mt-0.5">
          <p className="text-[22px] font-bold text-[#17365D] tracking-tight tabular-nums leading-tight">
            {value}
          </p>
          {change && (
            <span
              className={`inline-flex items-center gap-0.5 text-xs font-semibold tabular-nums shrink-0 ${
                isUp ? 'text-[#198754]' : 'text-[#DC3545]'
              }`}
            >
              {isUp ? (
                <ArrowUp className="w-3 h-3 stroke-[2.5]" />
              ) : (
                <ArrowDown className="w-3 h-3 stroke-[2.5]" />
              )}
              {change}
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
