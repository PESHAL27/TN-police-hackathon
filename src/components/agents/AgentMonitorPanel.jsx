import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, Cpu, RefreshCw } from 'lucide-react';
import { Panel } from '../ui/Panel';
import { AgentStatusBadge, PillBadge } from '../ui/StatusBadge';
import { AgentArchitectureGraph } from '../graphs/AgentArchitectureGraph';
import { cyberPatrolApi } from '../../services/apiClient';

const EXECUTION_MODE_DESCRIPTIONS = {
  deterministic_orchestrator: 'Rule-based workflow orchestration.',
  deterministic_baseline: 'Rule-based complaint analysis.',
  deterministic_correlation: 'Rule-based threat correlation.',
  deterministic_passive: 'Passive rule-based investigation and analysis.',
  llm_assisted: 'Optional LLM-assisted synthesis.',
};

function getExecutionModeDescription(mode) {
  if (!mode || mode === 'Not Available') return 'Execution mode unavailable.';
  return EXECUTION_MODE_DESCRIPTIONS[mode] || `Backend execution mode: ${mode}.`;
}

function formatDt(val) {
  if (!val) return 'Not Available';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  return d.toLocaleString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function AgentMonitorPanel() {
  const [reloadNonce, setReloadNonce] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [agentDefs, setAgentDefs] = useState([]);
  const [agentStatuses, setAgentStatuses] = useState([]);
  const [orchestratorStatus, setOrchestratorStatus] = useState(null);
  const [orchestratorRuns, setOrchestratorRuns] = useState([]);
  const [selectedRunCode, setSelectedRunCode] = useState('');
  const [selectedRunDetail, setSelectedRunDetail] = useState(null);
  const [agentLogs, setAgentLogs] = useState([]);
  const [selectedAgentId, setSelectedAgentId] = useState('agent-1');

  const refreshAll = useCallback(() => {
    setReloadNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');

    Promise.allSettled([
      cyberPatrolApi.listAgents(),
      cyberPatrolApi.getAgentsStatus(),
      cyberPatrolApi.getOrchestratorStatus(),
      cyberPatrolApi.listOrchestratorRuns('?limit=10'),
      cyberPatrolApi.getAgentLogs(),
    ]).then(([defsRes, statusRes, orchRes, runsRes, logsRes]) => {
      if (!active) return;

      const coreFailed = statusRes.status === 'rejected' && orchRes.status === 'rejected';
      if (coreFailed) {
        setError(
          statusRes.reason?.message ||
            orchRes.reason?.message ||
            'Unable to connect to FastAPI agent telemetry endpoints.'
        );
      }

      setAgentDefs(defsRes.status === 'fulfilled' ? defsRes.value : []);
      setAgentStatuses(statusRes.status === 'fulfilled' ? statusRes.value : []);
      setOrchestratorStatus(orchRes.status === 'fulfilled' ? orchRes.value : null);
      const runsList = runsRes.status === 'fulfilled' ? runsRes.value?.items || [] : [];
      setOrchestratorRuns(runsList);
      setAgentLogs(logsRes.status === 'fulfilled' ? logsRes.value : []);

      if (runsList.length > 0) {
        setSelectedRunCode((prev) =>
          prev && runsList.some((r) => r.run_code === prev) ? prev : runsList[0].run_code
        );
      } else {
        setSelectedRunCode('');
        setSelectedRunDetail(null);
      }
      setLoading(false);
    });

    return () => {
      active = false;
    };
  }, [reloadNonce]);

  useEffect(() => {
    if (!selectedRunCode) {
      setSelectedRunDetail(null);
      return;
    }
    let active = true;
    cyberPatrolApi
      .getOrchestratorRun(selectedRunCode)
      .then((detail) => {
        if (active) setSelectedRunDetail(detail);
      })
      .catch(() => {
        if (active) {
          const fallback = orchestratorRuns.find((r) => r.run_code === selectedRunCode) || null;
          setSelectedRunDetail(fallback);
        }
      });
    return () => {
      active = false;
    };
  }, [selectedRunCode, orchestratorRuns]);

  const mergedAgents = useMemo(() => {
    const defById = {};
    for (const d of agentDefs) defById[d.agent_id] = d;

    const statusById = {};
    for (const s of agentStatuses) statusById[s.agent_id] = s;

    const regById = {};
    if (orchestratorStatus) {
      regById[orchestratorStatus.agent_id] = orchestratorStatus.status || 'Active';
      for (const sp of orchestratorStatus.registered_specialists || []) {
        regById[sp.agent_id] = sp.status || 'Active';
      }
    }

    const stepByAgentId = {};
    for (const st of selectedRunDetail?.steps || []) {
      stepByAgentId[st.agent_id] = st;
    }

    const orderedIds =
      agentDefs.length > 0
        ? agentDefs.map((d) => d.agent_id)
        : agentStatuses.length > 0
        ? agentStatuses.map((s) => s.agent_id)
        : ['agent-1', 'agent-2', 'agent-3', 'agent-4', 'agent-5', 'agent-6'];

    return orderedIds.map((id, idx) => {
      const def = defById[id] || {};
      const st = statusById[id] || {};
      const step = stepByAgentId[id] || null;
      const execStatus = st.status || 'Idle';
      const registrationStatus = regById[id] || (def.agent_id || st.agent_id ? 'Active' : 'Not Available');

      let latestRunRef = 'Not Available';
      if (id === 'agent-1' && selectedRunDetail?.run_code) {
        latestRunRef = selectedRunDetail.run_code;
      } else if (step?.output_reference) {
        latestRunRef = step.output_reference;
      } else if (id === 'agent-1' && orchestratorStatus?.latest_execution?.log_code) {
        latestRunRef = orchestratorStatus.latest_execution.log_code;
      }

      return {
        agent_id: id,
        number: def.number || idx + 1,
        name: def.name || st.agent_name || id,
        role: def.role || 'Not Available',
        responsibilities: def.responsibilities || [],
        registrationStatus,
        status: execStatus,
        execution_mode: st.execution_mode || def.execution_mode || 'Not Available',
        currentTask: st.current_task || 'Not Available',
        lastExecution: st.last_execution || null,
        latestRunRef,
        stepInfo: step,
      };
    });
  }, [agentDefs, agentStatuses, orchestratorStatus, selectedRunDetail]);

  const selectedAgent = useMemo(() => {
    return mergedAgents.find((a) => a.agent_id === selectedAgentId) || mergedAgents[0] || null;
  }, [mergedAgents, selectedAgentId]);

  const logsForSelectedAgent = useMemo(() => {
    if (!selectedAgent) return [];
    return agentLogs
      .filter(
        (l) => l.agent_id === selectedAgent.agent_id || l.agent_name === selectedAgent.name
      )
      .slice(0, 8);
  }, [agentLogs, selectedAgent]);

  const llmInfo = orchestratorStatus?.llm_provider || null;
  const llmActive = Boolean(llmInfo?.active);
  const llmProviderLabel = !llmInfo
    ? 'Unavailable'
    : llmActive
    ? `Active (${llmInfo.provider}${llmInfo.model ? ` • ${llmInfo.model}` : ''})`
    : llmInfo.api_key_configured
    ? `Configured (${llmInfo.provider}${llmInfo.model ? ` • ${llmInfo.model}` : ''})`
    : 'Unavailable';

  const latestPersistedTimestamp = useMemo(() => {
    if (orchestratorStatus?.latest_execution?.completed_at) {
      return orchestratorStatus.latest_execution.completed_at;
    }
    if (orchestratorStatus?.latest_execution?.executed_at) {
      return orchestratorStatus.latest_execution.executed_at;
    }
    const timestamps = mergedAgents
      .map((a) => a.lastExecution)
      .filter(Boolean)
      .sort()
      .reverse();
    return timestamps[0] || null;
  }, [orchestratorStatus, mergedAgents]);

  const workflowAggregateStatus = useMemo(() => {
    if (error || mergedAgents.length === 0) return 'Unavailable';
    if (mergedAgents.some((a) => a.status === 'Running')) return 'Active (Running)';
    if (mergedAgents.every((a) => a.status === 'Completed')) return 'Completed (6/6 Registered)';
    if (orchestratorStatus?.status === 'Active') return 'Active';
    return mergedAgents.some((a) => a.status === 'Completed') ? 'Completed' : 'Idle';
  }, [error, mergedAgents, orchestratorStatus]);

  const monitorSubtitle = useMemo(() => {
    if (loading) return 'Loading live agent telemetry from FastAPI backend...';
    if (error) return 'Unable to fetch agent telemetry from FastAPI backend';
    if (llmInfo) {
      return llmActive
        ? `Live backend execution telemetry · LLM assistance active (${llmInfo.model})`
        : 'All six agents are registered and executing backend workflows. Current execution uses deterministic processing. Optional LLM assistance is disabled.';
    }
    return 'All six agents are registered and executing backend workflows. Current execution uses deterministic processing. Optional LLM assistance is disabled.';
  }, [loading, error, llmInfo, llmActive]);

  return (
    <div className="space-y-4">
      <AgentArchitectureGraph
        agents={mergedAgents}
        onSelectAgent={(ag) => setSelectedAgentId(ag.agent_id)}
      />

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <Panel
          title="Six-Agent Monitoring Interface"
          subtitle={monitorSubtitle}
          icon={Cpu}
          className="xl:col-span-8"
          headerRight={
            <div className="flex items-center gap-2">
              {orchestratorRuns.length > 0 && (
                <select
                  aria-label="Inspect orchestration run reference"
                  value={selectedRunCode}
                  onChange={(e) => setSelectedRunCode(e.target.value)}
                  className="cp-input h-8 px-2.5 text-xs font-mono cursor-pointer"
                >
                  {orchestratorRuns.map((run) => (
                    <option key={run.run_code} value={run.run_code}>
                      Run: {run.run_code} ({run.lifecycle_status})
                    </option>
                  ))}
                </select>
              )}
              <button
                type="button"
                onClick={refreshAll}
                className="cp-input h-8 px-2.5 text-xs inline-flex items-center gap-1 cursor-pointer"
                title="Refresh agent statuses"
              >
                <RefreshCw className="w-3.5 h-3.5 text-[#1765C5]" />
              </button>
            </div>
          }
          noPadding
        >
          {!loading && !error && (
            <div className="p-3 bg-[#F8FBFF] border-b border-[#B7D0EC] space-y-2.5 text-xs">
              <p className="text-[#17365D] leading-relaxed">
                {llmActive
                  ? `All six agents are registered and executing backend workflows with optional LLM assistance active (${llmInfo?.model}).`
                  : 'All six agents are registered and executing backend workflows. Current execution uses deterministic processing. Optional LLM assistance is disabled.'}
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
                <div className="cp-panel-compact p-2 bg-white">
                  <div className="text-[10.5px] text-[#64748B]">Agent Workflow</div>
                  <div className="font-semibold text-[#17365D] mt-0.5">{workflowAggregateStatus}</div>
                </div>
                <div className="cp-panel-compact p-2 bg-white">
                  <div className="text-[10.5px] text-[#64748B]">Execution Mode</div>
                  <div className="font-semibold text-[#17365D] mt-0.5">
                    {orchestratorStatus?.execution_mode || 'Not Available'}
                  </div>
                </div>
                <div className="cp-panel-compact p-2 bg-white">
                  <div className="text-[10.5px] text-[#64748B]">LLM Assistance</div>
                  <div className={`font-semibold mt-0.5 ${llmActive ? 'text-[#198754]' : 'text-[#64748B]'}`}>
                    {llmActive ? 'Active' : 'Disabled'}
                  </div>
                </div>
                <div className="cp-panel-compact p-2 bg-white">
                  <div className="text-[10.5px] text-[#64748B]">LLM Provider</div>
                  <div className="font-semibold text-[#17365D] mt-0.5 truncate" title={llmProviderLabel}>
                    {llmProviderLabel}
                  </div>
                </div>
                <div className="cp-panel-compact p-2 bg-white">
                  <div className="text-[10.5px] text-[#64748B]">Last Execution</div>
                  <div className="font-mono text-[11px] font-semibold text-[#17365D] mt-0.5">
                    {formatDt(latestPersistedTimestamp)}
                  </div>
                </div>
              </div>
            </div>
          )}

          {loading ? (
            <div className="p-8 text-center text-xs text-[#64748B]">
              Loading six-agent status and orchestration runs from backend...
            </div>
          ) : error ? (
            <div className="p-8 text-center text-xs text-[#991B1B]">
              <p>{error}</p>
              <button type="button" onClick={refreshAll} className="mt-2 cp-btn-outline text-xs">
                Retry
              </button>
            </div>
          ) : mergedAgents.length === 0 ? (
            <div className="p-8 text-center text-xs text-[#64748B]">
              No registered agent definitions returned by backend.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                    <th className="py-3 px-4">Agent Name</th>
                    <th className="py-3 px-3">Execution Status</th>
                    <th className="py-3 px-3">Execution Mode</th>
                    <th className="py-3 px-3">Current Task</th>
                    <th className="py-3 px-3">Last Execution</th>
                    <th className="py-3 px-4">Latest Run Ref</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                  {mergedAgents.map((agent) => {
                    const isSelected = selectedAgent?.agent_id === agent.agent_id;
                    return (
                      <tr
                        key={agent.agent_id}
                        onClick={() => setSelectedAgentId(agent.agent_id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-[#EAF3FF]' : 'hover:bg-[#EAF3FF]/50'
                        }`}
                      >
                        <td className="py-3 px-4">
                          <div className="font-semibold text-[#17365D]">{agent.name}</div>
                          <div className="text-[10.5px] text-[#64748B]">
                            Registered: {agent.registrationStatus}
                          </div>
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap">
                          <AgentStatusBadge status={agent.status} />
                        </td>
                        <td className="py-3 px-3">
                          <div className="text-xs font-medium text-[#17365D]">
                            {getExecutionModeDescription(agent.execution_mode)}
                          </div>
                          <div className="mt-1">
                            <PillBadge
                              variant={agent.execution_mode === 'llm_assisted' ? 'amber' : 'slate'}
                            >
                              {agent.execution_mode}
                            </PillBadge>
                          </div>
                        </td>
                        <td className="py-3 px-3 text-xs text-[#64748B] max-w-[240px]">
                          {agent.currentTask}
                        </td>
                        <td className="py-3 px-3 font-mono text-xs text-[#17365D] whitespace-nowrap">
                          {formatDt(agent.lastExecution)}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-[#1765C5] whitespace-nowrap">
                          {agent.latestRunRef}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel
          title={selectedAgent ? selectedAgent.name : 'Agent Inspector'}
          subtitle={
            selectedAgent
              ? `Reg: ${selectedAgent.registrationStatus} • Exec: ${selectedAgent.status} • Last: ${formatDt(selectedAgent.lastExecution)}`
              : 'Select an agent row or topology node'
          }
          icon={Activity}
          className="xl:col-span-4"
        >
          {!selectedAgent ? (
            <div className="text-xs text-[#64748B]">Select an agent to inspect persisted logs.</div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="cp-panel-compact p-3">
                <div className="flex items-center justify-between gap-2 mb-1.5 flex-wrap">
                  <span className="font-semibold text-[#1765C5]">Registered Role &amp; Scope</span>
                  <PillBadge variant={selectedAgent.execution_mode === 'llm_assisted' ? 'amber' : 'slate'}>
                    {selectedAgent.execution_mode}
                  </PillBadge>
                </div>
                <div className="text-[11.5px] font-medium text-[#17365D] mb-1.5">
                  {getExecutionModeDescription(selectedAgent.execution_mode)}
                </div>
                <div className="grid grid-cols-2 gap-1.5 mb-2 text-[11px] bg-[#F8FBFF] p-2 rounded border border-[#B7D0EC]/70">
                  <div>
                    <span className="text-[#64748B]">Agent Workflow:</span>{' '}
                    <strong className="text-[#17365D]">{selectedAgent.status}</strong>
                  </div>
                  <div>
                    <span className="text-[#64748B]">LLM Assistance:</span>{' '}
                    <strong className="text-[#17365D]">{llmActive ? 'Active' : 'Disabled'}</strong>
                  </div>
                  <div className="col-span-2">
                    <span className="text-[#64748B]">LLM Provider:</span>{' '}
                    <strong className="text-[#17365D]">{llmProviderLabel}</strong>
                  </div>
                  <div className="col-span-2">
                    <span className="text-[#64748B]">Last Execution:</span>{' '}
                    <strong className="font-mono text-[#17365D]">{formatDt(selectedAgent.lastExecution)}</strong>
                  </div>
                </div>
                <p className="text-[#64748B] mb-2">{selectedAgent.role}</p>
                {selectedAgent.responsibilities.length > 0 ? (
                  <ul className="space-y-1 list-disc list-inside text-[#17365D]">
                    {selectedAgent.responsibilities.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-[#64748B]">Responsibilities not available.</p>
                )}
              </div>

              {selectedAgent.stepInfo && (
                <div className="cp-panel-compact p-3 bg-[#F8FBFF]">
                  <div className="font-semibold text-[#17365D] mb-1">
                    Run {selectedRunCode} Step Telemetry
                  </div>
                  <div className="text-[11px] text-[#64748B] space-y-0.5">
                    <div>Status: <strong className="text-[#17365D]">{selectedAgent.stepInfo.status}</strong></div>
                    <div>Output Ref: <span className="font-mono text-[#1765C5]">{selectedAgent.stepInfo.output_reference || 'Not Available'}</span></div>
                    <div>Reason: {selectedAgent.stepInfo.selection_reason}</div>
                  </div>
                </div>
              )}

              <div className="cp-panel-compact p-3 bg-white">
                <div className="font-semibold text-[#17365D] mb-1.5">
                  Persisted Execution Logs ({logsForSelectedAgent.length})
                </div>
                {logsForSelectedAgent.length === 0 ? (
                  <div className="text-[11.5px] text-[#64748B]">
                    No persisted execution logs recorded for this agent yet.
                  </div>
                ) : (
                  <div className="space-y-2 max-h-56 overflow-y-auto font-mono text-[11px]">
                    {logsForSelectedAgent.map((log) => (
                      <div key={log.log_code} className="border-b border-[#EAF3FF] pb-1.5 last:border-b-0">
                        <div className="flex items-center justify-between gap-2 text-[#17365D]">
                          <span className="font-semibold">{log.log_code} ({log.status})</span>
                          <span className="text-[#64748B]">{log.duration_ms}ms</span>
                        </div>
                        <div className="text-[#64748B] mt-0.5 leading-snug">
                          {log.message || log.current_task}
                        </div>
                        {log.error_detail && (
                          <div className="text-[#DC3545] mt-0.5">Error: {log.error_detail}</div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
