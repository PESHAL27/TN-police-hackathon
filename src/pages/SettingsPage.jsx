import React, { useCallback, useEffect, useState } from 'react';
import { Bot, Database, RefreshCw, ServerCog, ShieldCheck } from 'lucide-react';
import { Panel } from '../components/ui/Panel';
import { Tabs } from '../components/ui/Tabs';
import { PillBadge } from '../components/ui/StatusBadge';
import { API_CONFIG, cyberPatrolApi } from '../services/apiClient';

const EXTERNAL_ADAPTERS = [
  {
    name: 'NCRP 1930 Daily Feed / Automated Pull',
    status: 'Manual CSV/XLSX Ingestion Active',
    note: 'Daily XLSX/CSV upload supported via Investigations intake.',
    variant: 'blue',
  },
  {
    name: 'Authorised Threat Blacklist Feeds (CERT-In / Internal)',
    status: 'Not Connected (Local DB Only)',
    note: 'Correlations currently operate against local SQLite complaint and indicator tables.',
    variant: 'slate',
  },
  {
    name: 'WHOIS / Passive DNS / SSL Telemetry',
    status: 'Not Connected (Passive Heuristic Only)',
    note: 'Domain ownership and live TLS certificates remain unverified without external adapters.',
    variant: 'slate',
  },
  {
    name: 'NPCI UPI / Bank Nodal KYC Verification',
    status: 'Not Connected',
    note: 'Payment intelligence evaluates complaint/scraped patterns passively; account ownership requires formal CrPC 91 / BNSS 94 verification.',
    variant: 'slate',
  },
];

export function SettingsPage() {
  const [activeTab, setActiveTab] = useState('runtime');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [systemStatus, setSystemStatus] = useState(null);
  const [orchestratorStatus, setOrchestratorStatus] = useState(null);

  const loadConfig = useCallback(async () => {
    setLoading(true);
    setError('');
    const [sysRes, orchRes] = await Promise.allSettled([
      cyberPatrolApi.getSystemStatus(),
      cyberPatrolApi.getOrchestratorStatus(),
    ]);
    if (sysRes.status === 'fulfilled') setSystemStatus(sysRes.value);
    if (orchRes.status === 'fulfilled') setOrchestratorStatus(orchRes.value);
    if (sysRes.status === 'rejected' && orchRes.status === 'rejected') {
      setError(sysRes.reason?.message || 'Unable to connect to FastAPI configuration endpoints.');
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    loadConfig();
  }, [loadConfig]);

  const llm = orchestratorStatus?.llm_provider || null;

  const tabs = [
    { id: 'runtime', label: 'Backend & Database', icon: ServerCog },
    { id: 'agents', label: 'Agent & LLM Policy', icon: Bot },
    { id: 'sources', label: 'External Integrations', icon: Database },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-[22px] font-bold text-[#17365D] tracking-tight">
              System Configuration
            </h1>
            <PillBadge variant="blue">Read-Only Runtime Telemetry</PillBadge>
          </div>
          <p className="text-[12.5px] text-[#64748B] mt-0.5">
            Verified FastAPI deployment settings, SQLite database telemetry, six-agent LLM safeguards &amp; adapter readiness
          </p>
        </div>

        <button
          type="button"
          onClick={loadConfig}
          disabled={loading}
          className="cp-btn-outline text-xs cursor-pointer disabled:opacity-60"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          {loading ? 'Refreshing...' : 'Refresh Status'}
        </button>
      </div>

      {error && (
        <div className="cp-panel p-3 border-[#DC3545] bg-[#FEF2F2] text-xs text-[#991B1B]">
          {error}
        </div>
      )}

      <Tabs tabs={tabs} activeTab={activeTab} onChange={setActiveTab} />

      {/* TAB 1: BACKEND & DATABASE RUNTIME */}
      {activeTab === 'runtime' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Panel
            title="FastAPI Backend & Database Runtime"
            subtitle="Live environment telemetry from /api/v1/system/status"
            icon={ServerCog}
          >
            <div className="space-y-2.5 text-xs">
              <div className="cp-panel-compact p-3 flex items-center justify-between">
                <span className="text-[#64748B]">Frontend API Base URL</span>
                <span className="font-mono font-semibold text-[#17365D]">
                  {API_CONFIG.baseUrl || 'Same-Origin Proxy'}
                </span>
              </div>
              <div className="cp-panel-compact p-3 flex items-center justify-between">
                <span className="text-[#64748B]">Backend Service</span>
                <span className="font-semibold text-[#17365D]">
                  {systemStatus?.app_name || 'Unavailable'} ({systemStatus?.version || '—'})
                </span>
              </div>
              <div className="cp-panel-compact p-3 flex items-center justify-between">
                <span className="text-[#64748B]">Environment &amp; Database</span>
                <PillBadge variant={systemStatus?.database_connected ? 'green' : 'red'}>
                  {systemStatus?.database_connected
                    ? `${systemStatus.database_backend} Connected (${systemStatus.environment})`
                    : 'Disconnected'}
                </PillBadge>
              </div>
            </div>
          </Panel>

          <Panel
            title="Persisted Database Counts"
            subtitle="Live record totals stored locally in SQLite"
            icon={Database}
          >
            {!systemStatus?.counts ? (
              <div className="text-xs text-[#64748B] py-4">
                Database record counts unavailable.
              </div>
            ) : (
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-xs">
                {Object.entries(systemStatus.counts).map(([key, count]) => (
                  <div key={key} className="cp-panel-compact p-2.5 bg-white">
                    <div className="text-[11px] text-[#64748B] capitalize">
                      {key.replace(/_/g, ' ')}
                    </div>
                    <div className="text-base font-bold text-[#17365D] mt-0.5">{count}</div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 2: SIX-AGENT & LLM POLICY */}
      {activeTab === 'agents' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Panel
            title="LLM Provider & Fallback Safeguards"
            subtitle="Managed strictly in backend/.env (API keys never exposed to browser)"
            icon={Bot}
          >
            <div className="space-y-2.5 text-xs">
              <div className="cp-panel-compact p-3 flex items-center justify-between">
                <span className="text-[#64748B]">Configured Provider / Model</span>
                <span className="font-mono font-semibold text-[#17365D]">
                  {llm ? `${llm.provider} • ${llm.model}` : 'Unavailable'}
                </span>
              </div>
              <div className="cp-panel-compact p-3 flex items-center justify-between">
                <span className="text-[#64748B]">LLM Activation Status</span>
                <PillBadge variant={llm?.active ? 'green' : 'amber'}>
                  {llm?.active ? 'Active (Bounded Unverified Assist)' : 'Disabled / Deterministic Fallback'}
                </PillBadge>
              </div>
              <div className="cp-panel-compact p-3 flex items-center justify-between">
                <span className="text-[#64748B]">Backend Key Configured</span>
                <PillBadge variant={llm?.api_key_configured ? 'blue' : 'slate'}>
                  {llm?.api_key_configured ? 'Configured Server-Side Only' : 'Missing'}
                </PillBadge>
              </div>
              {llm?.status_message && (
                <div className="text-[11.5px] text-[#475569] bg-[#F8FBFF] p-3 rounded border border-[#B7D0EC]">
                  {llm.status_message}
                </div>
              )}
            </div>
          </Panel>

          <Panel
            title="Human-in-the-Loop Governance"
            subtitle="Mandatory constraints from Hackathon Requirement Document"
            icon={ShieldCheck}
          >
            <ul className="space-y-2 text-xs text-[#475569] list-disc list-inside leading-relaxed">
              <li>
                <strong className="text-[#17365D]">Decision-Support Only:</strong> AI classifications, red flags, and LLM notes are analytical leads, not conclusive findings.
              </li>
              <li>
                <strong className="text-[#17365D]">Deterministic Authoritative Scoring:</strong> LLM outputs cannot alter risk scores, evidence tiers, or verification status.
              </li>
              <li>
                <strong className="text-[#17365D]">Mandatory Human Verification:</strong> Authorised officer verification is required before issuing takedown or legal notices.
              </li>
              <li>
                <strong className="text-[#17365D]">Passive Inspection &amp; PII Masking:</strong> Raw UPI IDs, phones, and sensitive identifiers are masked before external LLM prompts.
              </li>
            </ul>
          </Panel>
        </div>
      )}

      {/* TAB 3: EXTERNAL INTELLIGENCE ADAPTERS */}
      {activeTab === 'sources' && (
        <Panel
          title="Intelligence Feed & Verification Adapters"
          subtitle="Current connectivity status of internal and external sources"
          icon={Database}
        >
          <div className="space-y-2.5 text-xs">
            {EXTERNAL_ADAPTERS.map((src) => (
              <div
                key={src.name}
                className="cp-panel-compact p-3.5 flex flex-wrap items-center justify-between gap-3 bg-white"
              >
                <div>
                  <div className="font-semibold text-[#17365D]">{src.name}</div>
                  <div className="text-[11px] text-[#64748B] mt-0.5">{src.note}</div>
                </div>
                <PillBadge variant={src.variant}>{src.status}</PillBadge>
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
