import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Cpu,
  PlayCircle,
  RefreshCw,
} from 'lucide-react';
import { Panel } from '../ui/Panel';
import { PillBadge } from '../ui/StatusBadge';
import { cyberPatrolApi } from '../../services/apiClient';

function formatDt(val) {
  if (!val) return '—';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  return d.toLocaleString('en-IN', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function InvestigationPipelineTab({
  cases = [],
  orchestratorRuns = [],
  loadingRuns = false,
  runsError = '',
  onRefreshRuns,
}) {
  const [selectedRunCode, setSelectedRunCode] = useState('');
  const [selectedCaseCode, setSelectedCaseCode] = useState('');
  const [inspectedStepIdx, setInspectedStepIdx] = useState(0);
  const [isTriggering, setIsTriggering] = useState(false);
  const [triggerError, setTriggerError] = useState('');
  const [triggerSuccess, setTriggerSuccess] = useState('');

  useEffect(() => {
    if (orchestratorRuns.length > 0 && !orchestratorRuns.some((r) => r.run_code === selectedRunCode)) {
      setSelectedRunCode(orchestratorRuns[0].run_code);
      setInspectedStepIdx(0);
    }
  }, [orchestratorRuns, selectedRunCode]);

  useEffect(() => {
    if (cases.length > 0 && !selectedCaseCode) {
      setSelectedCaseCode(cases[0].case_code);
    }
  }, [cases, selectedCaseCode]);

  const activeRun = useMemo(() => {
    return orchestratorRuns.find((r) => r.run_code === selectedRunCode) || orchestratorRuns[0] || null;
  }, [orchestratorRuns, selectedRunCode]);

  const steps = activeRun?.steps || [];
  const inspectedStep = steps[inspectedStepIdx] || steps[0] || null;

  const handleRunOrchestrator = async () => {
    if (!selectedCaseCode) return;
    setIsTriggering(true);
    setTriggerError('');
    setTriggerSuccess('');
    try {
      const res = await cyberPatrolApi.runOrchestrator({
        case_ids: [selectedCaseCode],
        execution_strategy: 'sequential',
        include_report: true,
        force_reanalyze: true,
      });
      setTriggerSuccess(
        `Orchestration ${res.run_code} finished (${res.lifecycle_status})${res.final_report_code ? ` • Report ${res.final_report_code}` : ''}.`
      );
      setSelectedRunCode(res.run_code);
      setInspectedStepIdx(0);
      if (onRefreshRuns) await onRefreshRuns();
    } catch (err) {
      setTriggerError(err?.message || 'Failed to trigger Chief Intelligence Orchestrator.');
    } finally {
      setIsTriggering(false);
    }
  };

  return (
    <div className="space-y-4">
      <Panel
        title="AI Investigation Pipeline & Orchestration Telemetry"
        subtitle="Chief Intelligence Orchestrator 8-node LangGraph execution history & specialist dispatch"
        icon={Cpu}
        headerRight={
          <div className="flex flex-wrap items-center gap-2">
            {cases.length > 0 && (
              <select
                aria-label="Select case to orchestrate"
                value={selectedCaseCode}
                onChange={(e) => setSelectedCaseCode(e.target.value)}
                className="cp-input h-8 px-2.5 text-xs cursor-pointer"
              >
                {cases.map((c) => (
                  <option key={c.case_code} value={c.case_code}>
                    {c.case_code} ({c.category})
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              disabled={isTriggering || !selectedCaseCode}
              onClick={handleRunOrchestrator}
              className="cp-btn-primary text-xs py-1.5 px-3 disabled:opacity-60"
            >
              <PlayCircle className="w-3.5 h-3.5" />
              {isTriggering ? 'Orchestrating...' : 'Run Orchestrator'}
            </button>
            <button
              type="button"
              onClick={onRefreshRuns}
              className="cp-input h-8 px-2.5 text-xs inline-flex items-center gap-1 cursor-pointer"
              title="Refresh orchestration runs"
            >
              <RefreshCw className="w-3.5 h-3.5 text-[#1765C5]" />
            </button>
          </div>
        }
      >
        {triggerError && (
          <div className="mb-3 rounded-lg border border-[#DC3545]/40 bg-[#FEF2F2] px-3 py-2 text-xs text-[#991B1B]">
            {triggerError}
          </div>
        )}
        {triggerSuccess && (
          <div className="mb-3 rounded-lg border border-[#198754]/40 bg-[#ECFDF5] px-3 py-2 text-xs text-[#065F46]">
            {triggerSuccess}
          </div>
        )}

        {loadingRuns ? (
          <div className="py-8 text-center text-xs text-[#64748B]">
            Loading persisted orchestration runs from FastAPI backend...
          </div>
        ) : runsError ? (
          <div className="rounded-lg border border-[#DC3545]/40 bg-[#FEF2F2] p-4 text-center text-xs text-[#991B1B]">
            <p>{runsError}</p>
            <button type="button" onClick={onRefreshRuns} className="mt-2 cp-btn-outline text-xs">
              Retry
            </button>
          </div>
        ) : !activeRun ? (
          <div className="py-8 text-center text-xs text-[#64748B]">
            No orchestration runs executed yet. Select a case above and click &quot;Run Orchestrator&quot; to execute the sequential six-agent workflow.
          </div>
        ) : (
          <div className="space-y-4">
            {/* Run Selector & Summary Bar */}
            <div className="cp-panel-compact p-3 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-semibold text-[#17365D]">Orchestration Run:</span>
                <select
                  aria-label="Select orchestration run"
                  value={activeRun.run_code}
                  onChange={(e) => {
                    setSelectedRunCode(e.target.value);
                    setInspectedStepIdx(0);
                  }}
                  className="cp-input h-8 px-2.5 text-xs font-mono cursor-pointer"
                >
                  {orchestratorRuns.map((run) => (
                    <option key={run.run_code} value={run.run_code}>
                      {run.run_code} — {run.lifecycle_status} ({run.case_codes?.join(', ') || run.complaint_codes?.join(', ')})
                    </option>
                  ))}
                </select>
                <PillBadge
                  variant={
                    activeRun.lifecycle_status === 'completed'
                      ? 'green'
                      : activeRun.lifecycle_status === 'partially_completed'
                      ? 'amber'
                      : 'red'
                  }
                >
                  {activeRun.lifecycle_status}
                </PillBadge>
                <PillBadge variant="slate">{activeRun.effective_strategy}</PillBadge>
              </div>
              <div className="text-[11.5px] text-[#64748B] font-mono">
                {activeRun.final_report_code ? `Report: ${activeRun.final_report_code} • ` : ''}
                {formatDt(activeRun.completed_at || activeRun.started_at)}
              </div>
            </div>

            {activeRun.executive_summary?.overall_alert_posture && (
              <div className="cp-panel-compact p-3 text-xs text-[#17365D] bg-[#EAF3FF]/60 border-[#3478D5]">
                <span className="font-semibold text-[#1765C5]">Alert Posture: </span>
                {activeRun.executive_summary.overall_alert_posture}
              </div>
            )}

            {/* Specialist Step Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3">
              {steps.map((step, idx) => {
                const isSelected = inspectedStepIdx === idx;
                const status = step.status;
                return (
                  <button
                    key={`${step.agent_id}-${step.step_order}`}
                    type="button"
                    onClick={() => setInspectedStepIdx(idx)}
                    className={`text-left p-3 rounded-[10px] border transition cursor-pointer ${
                      isSelected
                        ? 'bg-[#EAF3FF] border-[#1765C5] shadow-sm'
                        : 'bg-white border-[#3478D5]/60 hover:bg-[#EAF3FF]/50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-mono font-bold text-[#1765C5]">
                        STEP {step.step_order}
                      </span>
                      {status === 'completed' ? (
                        <CheckCircle2 className="w-4 h-4 text-[#198754]" />
                      ) : status === 'failed' ? (
                        <AlertCircle className="w-4 h-4 text-[#DC3545]" />
                      ) : (
                        <Clock className="w-4 h-4 text-[#64748B]" />
                      )}
                    </div>
                    <div className="text-[13px] font-semibold text-[#17365D] mt-1.5">
                      {step.agent_name}
                    </div>
                    <div className="text-[11px] text-[#64748B] mt-1 truncate">
                      {step.stage_name}
                    </div>
                    <div className="mt-2 flex items-center gap-1.5">
                      <PillBadge
                        variant={
                          status === 'completed'
                            ? 'green'
                            : status === 'failed'
                            ? 'red'
                            : 'slate'
                        }
                      >
                        {status}
                      </PillBadge>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Selected Step Telemetry & 8-Node LangGraph Trace */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              {inspectedStep && (
                <div className="lg:col-span-6 cp-panel-compact p-4 bg-[#F8FBFF]">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-[#B7D0EC]">
                    <div>
                      <div className="text-xs font-semibold text-[#1765C5]">
                        Step {inspectedStep.step_order}: {inspectedStep.agent_name}
                      </div>
                      <div className="text-[11px] text-[#64748B]">
                        Output Ref: {inspectedStep.output_reference || 'None'} • Log: {inspectedStep.specialist_log_code || '—'}
                      </div>
                    </div>
                    <PillBadge variant={inspectedStep.status === 'completed' ? 'green' : 'amber'}>
                      Retries: {inspectedStep.retry_count}/{inspectedStep.max_retries}
                    </PillBadge>
                  </div>
                  <div className="mt-3 space-y-1.5 text-xs text-[#17365D]">
                    <div>
                      <span className="font-semibold">Selection Reason: </span>
                      {inspectedStep.selection_reason}
                    </div>
                    <div>
                      <span className="font-semibold">Window: </span>
                      {formatDt(inspectedStep.started_at)} → {formatDt(inspectedStep.completed_at)}
                    </div>
                    {inspectedStep.error_detail && (
                      <div className="text-[#DC3545]">
                        <span className="font-semibold">Error: </span>
                        {inspectedStep.error_detail}
                      </div>
                    )}
                  </div>
                </div>
              )}

              <div className="lg:col-span-6 cp-panel-compact p-4 bg-[#F8FBFF]">
                <div className="text-xs font-semibold text-[#1765C5] pb-2 border-b border-[#B7D0EC]">
                  LangGraph 8-Node Execution Trace ({activeRun.workflow_trace?.length || 0} nodes)
                </div>
                <div className="mt-2.5 space-y-1.5 max-h-48 overflow-y-auto text-[11.5px]">
                  {(activeRun.workflow_trace || []).map((tr, i) => (
                    <div key={i} className="flex items-start justify-between gap-2 border-b border-[#EAF3FF] pb-1">
                      <div>
                        <span className="font-mono font-semibold text-[#17365D]">{tr.node}</span>
                        <div className="text-[#64748B]">{tr.detail}</div>
                      </div>
                      <PillBadge variant={tr.outcome === 'completed' ? 'green' : 'slate'}>
                        {tr.outcome}
                      </PillBadge>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
