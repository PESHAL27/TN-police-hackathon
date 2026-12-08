import React, { useMemo, useState } from 'react';
import { Clock, FileText, RefreshCw, Shield } from 'lucide-react';
import { Panel } from '../ui/Panel';
import { PillBadge, RiskDotStatus, RiskScoreText } from '../ui/StatusBadge';

function formatDt(val) {
  if (!val) return '—';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  return d.toLocaleString('en-IN', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

export function OfficerCommandCenterTab({
  cases = [],
  orchestratorRuns = [],
  reports = [],
  loading = false,
  error = '',
  onRefresh,
  onOpenCase,
}) {
  const [statusFilter, setStatusFilter] = useState('All');

  const pendingCases = useMemo(
    () => cases.filter((c) => c.case_status !== 'Resolved' && c.case_status !== 'Closed'),
    [cases]
  );
  const highRiskCases = useMemo(
    () => cases.filter((c) => c.risk_level === 'High' || c.risk_level === 'Critical'),
    [cases]
  );

  const statuses = useMemo(
    () => ['All', ...Array.from(new Set(cases.map((c) => c.case_status).filter(Boolean)))],
    [cases]
  );

  const filteredQueue = useMemo(() => {
    if (statusFilter === 'All') return pendingCases;
    return cases.filter((c) => c.case_status === statusFilter);
  }, [cases, pendingCases, statusFilter]);

  return (
    <div className="space-y-4">
      {/* Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="cp-panel p-4">
          <div className="text-xs text-[#64748B]">Pending Investigations</div>
          <div className="text-2xl font-bold text-[#17365D] mt-1">
            {loading ? '...' : pendingCases.length}
          </div>
          <div className="text-[11px] font-medium text-[#1765C5] mt-0.5">
            Open cases in SQLite
          </div>
        </div>
        <div className="cp-panel p-4">
          <div className="text-xs text-[#64748B]">High / Critical Risk Cases</div>
          <div className="text-2xl font-bold text-[#DC3545] mt-1">
            {loading ? '...' : highRiskCases.length}
          </div>
          <div className="text-[11px] font-medium text-[#DC3545] mt-0.5">
            Requires officer review
          </div>
        </div>
        <div className="cp-panel p-4">
          <div className="text-xs text-[#64748B]">Orchestration Runs</div>
          <div className="text-2xl font-bold text-[#17365D] mt-1">
            {loading ? '...' : orchestratorRuns.length}
          </div>
          <div className="text-[11px] text-[#64748B] mt-0.5">Persisted workflow runs</div>
        </div>
        <div className="cp-panel p-4">
          <div className="text-xs text-[#64748B]">Investigation Reports</div>
          <div className="text-2xl font-bold text-[#198754] mt-1">
            {loading ? '...' : reports.length}
          </div>
          <div className="text-[11px] font-medium text-[#198754] mt-0.5">
            Awaiting officer verification
          </div>
        </div>
      </div>

      {/* Investigation Queue */}
      <Panel
        title="Officer Command Center — Priority Investigation Queue"
        subtitle="Live database case backlog, risk posture, and officer verification queue"
        icon={Shield}
        headerRight={
          <div className="flex items-center gap-2">
            <select
              aria-label="Filter queue by case status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="cp-input h-8 px-2.5 text-xs cursor-pointer"
            >
              {statuses.map((s) => (
                <option key={s} value={s}>
                  {s === 'All' ? 'All Open Statuses' : s}
                </option>
              ))}
            </select>
            {onRefresh && (
              <button
                type="button"
                onClick={onRefresh}
                className="cp-input h-8 px-2.5 text-xs inline-flex items-center gap-1 cursor-pointer"
                title="Refresh queue"
              >
                <RefreshCw className="w-3.5 h-3.5 text-[#1765C5]" />
              </button>
            )}
          </div>
        }
        noPadding
      >
        {loading ? (
          <div className="p-6 text-center text-xs text-[#64748B]">
            Loading officer investigation queue from backend...
          </div>
        ) : error ? (
          <div className="p-6 text-center text-xs text-[#991B1B]">
            <p>{error}</p>
            {onRefresh && (
              <button type="button" onClick={onRefresh} className="mt-2 cp-btn-outline text-xs">
                Retry
              </button>
            )}
          </div>
        ) : filteredQueue.length === 0 ? (
          <div className="p-6 text-center text-xs text-[#64748B]">
            No investigation cases match the selected queue filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                  <th className="py-3 px-4">Case ID</th>
                  <th className="py-3 px-3">Category & District</th>
                  <th className="py-3 px-3">NCRP Ref</th>
                  <th className="py-3 px-3">Risk Assessment</th>
                  <th className="py-3 px-3">Case Status</th>
                  <th className="py-3 px-3">Last Updated</th>
                  <th className="py-3 px-4 text-right">Dossier</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                {filteredQueue.map((c) => {
                  const linkedReports = reports.filter((r) => r.case_id === c.id);
                  return (
                    <tr key={c.case_code} className="hover:bg-[#EAF3FF]/50">
                      <td className="py-3 px-4 font-mono font-semibold text-[#1765C5] whitespace-nowrap">
                        {c.case_code}
                      </td>
                      <td className="py-3 px-3">
                        <div className="font-medium text-[#17365D]">{c.category}</div>
                        <div className="text-[11px] text-[#64748B]">{c.district}</div>
                      </td>
                      <td className="py-3 px-3 font-mono text-xs text-[#64748B] whitespace-nowrap">
                        {c.ncrp_ref}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <RiskScoreText score={c.risk_score} level={c.risk_level} />
                          <RiskDotStatus level={c.risk_level} />
                        </div>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <PillBadge
                            variant={
                              c.case_status === 'Resolved'
                                ? 'green'
                                : c.case_status === 'Awaiting Review'
                                ? 'amber'
                                : 'blue'
                            }
                          >
                            {c.case_status}
                          </PillBadge>
                          {linkedReports.length > 0 && (
                            <PillBadge variant="slate">
                              <FileText className="w-3 h-3 mr-1" /> {linkedReports.length} Report(s)
                            </PillBadge>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1 font-mono text-xs text-[#64748B]">
                          <Clock className="w-3.5 h-3.5" />
                          {formatDt(c.updated_at || c.created_at)}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onOpenCase(c)}
                          className="px-2.5 py-1 rounded-md text-xs font-medium text-[#1765C5] bg-white border border-[#3478D5] hover:bg-[#1765C5] hover:text-white cursor-pointer"
                        >
                          Open Detail
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
