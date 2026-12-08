import React from 'react';

export function Tabs({ tabs, activeTab, onChange }) {
  return (
    <div className="bg-white border border-[#3478D5] rounded-[11px] p-1 inline-flex flex-wrap gap-1 shadow-[0_2px_8px_rgba(23,54,93,0.05)]">
      {tabs.map((tab) => {
        const Icon = tab.icon;
        const isActive = activeTab === tab.id;
        return (
          <button
            key={tab.id}
            type="button"
            onClick={() => onChange(tab.id)}
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-[8px] text-[12.5px] font-medium transition cursor-pointer ${
              isActive
                ? 'bg-[#1765C5] text-white shadow-sm'
                : 'text-[#17365D] hover:bg-[#DCEAF9]/70 hover:text-[#1765C5]'
            }`}
          >
            {Icon && <Icon className="w-3.5 h-3.5 shrink-0" />}
            <span>{tab.label}</span>
            {typeof tab.count === 'number' && (
              <span
                className={`text-[10.5px] px-1.5 py-0.5 rounded-full font-semibold ${
                  isActive ? 'bg-white/20 text-white' : 'bg-[#DCEAF9] text-[#1765C5]'
                }`}
              >
                {tab.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
