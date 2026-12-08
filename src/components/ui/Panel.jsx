import React from 'react';

export function DemoBadge({ label = 'DEMO DATA', className = '', onDark = false }) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[10.5px] font-semibold tracking-wide uppercase border ${
        onDark
          ? 'bg-white/15 text-[#D1DFEF] border-white/25'
          : 'bg-white/90 text-[#1765C5] border-[#3478D5]/60'
      } ${className}`}
      title="Sample demonstration data shown until FastAPI backend is connected"
    >
      {label}
    </span>
  );
}

export function Panel({
  title,
  subtitle,
  icon: Icon,
  headerRight,
  showDemoBadge = false,
  demoLabel = 'DEMO DATA',
  className = '',
  bodyClassName = '',
  noPadding = false,
  children,
}) {
  return (
    <section className={`cp-panel overflow-hidden ${className}`}>
      {(title || headerRight) && (
        <header className="flex flex-wrap items-center justify-between gap-2 px-5 pt-3.5 pb-3 border-b border-[#245080] bg-[#102B52]">
          <div className="flex items-center gap-2.5 min-w-0">
            {Icon && (
              <span className="inline-flex items-center justify-center w-7 h-7 rounded-lg bg-white/10 border border-white/20 text-white shrink-0">
                <Icon className="w-4 h-4 text-white" />
              </span>
            )}
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className="text-[14.5px] font-semibold text-white leading-tight truncate">
                  {title}
                </h2>
                {showDemoBadge && <DemoBadge label={demoLabel} onDark />}
              </div>
              {subtitle && (
                <p className="text-[11.5px] text-[#D1DFEF] mt-0.5 truncate">{subtitle}</p>
              )}
            </div>
          </div>
          {headerRight && <div className="flex items-center gap-2 shrink-0">{headerRight}</div>}
        </header>
      )}
      <div className={`bg-white ${noPadding ? '' : 'p-4 sm:p-5'} ${bodyClassName}`}>{children}</div>
    </section>
  );
}
