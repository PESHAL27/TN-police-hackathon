import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  BarChart2,
  Calendar,
  CheckCircle2,
  ChevronRight,
  Cpu,
  FileText,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { StatCard } from '../components/ui/StatCard';
import { Panel } from '../components/ui/Panel';
import {
  AgentStatusBadge,
  PillBadge,
  RiskDotStatus,
  RiskScoreText,
} from '../components/ui/StatusBadge';
import { InvestigationTrendChart } from '../components/charts/InvestigationTrendChart';
import { RiskDonutChart } from '../components/charts/RiskDonutChart';
import { cyberPatrolApi } from '../services/apiClient';

const SEVERITY_RANK = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

function isDemoOrInformationalThreatRecord(threat) {
  const src = String(threat?.source_feed || '').toLowerCase();
  const hits = String(threat?.blacklist_hits || '').toLowerCase();
  const sum = String(threat?.summary || '').toLowerCase();
  return (
    src.includes('schema') ||
    hits.includes('(sample)') ||
    sum.includes('sample threat intelligence') ||
    sum.includes('demo')
  );
}

function isDemoOrExcludedFinding(finding) {
  const evType = String(finding?.evidence_type || '').toLowerCase();
  const factStatus = String(finding?.factual_verification_status || '').toLowerCase();
  const verStatus = String(finding?.verification_status || '').toLowerCase();
  return (
    evType === 'demo_reference' ||
    factStatus === 'demo_reference_only' ||
    factStatus === 'empty_artifact_no_content' ||
    verStatus.includes('demo reference only')
  );
}

function deriveVerificationTag(item) {
  const fact = String(item?.factual_verification_status || '').toLowerCase();
  const evType = String(item?.evidence_type || '').toLowerCase();
  const ver = String(item?.verification_status || '').toLowerCase();

  if (fact === 'exact_identifier_match' || fact === 'present_but_unverified_external' || evType.includes('correlation')) {
    return { label: 'Exact Match · Unverified', variant: 'blue' };
  }
  if (fact === 'heuristic_indicator_only' || evType.includes('heuristic') || ver.includes('heuristic')) {
    return { label: 'Heuristic · Unverified', variant: 'amber' };
  }
  if (fact === 'present_but_unverified_artifact' || ver.includes('sha-256')) {
    return { label: 'Artifact Hash · Unverified', variant: 'slate' };
  }
  return { label: 'Unverified · Deterministic', variant: 'slate' };
}

const PERIOD_DAYS = {
  '7d': 7,
  '30d': 30,
  '90d': 90,
};

function parseIsoDate(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function formatDateTime(value) {
  const date = parseIsoDate(value);
  if (!date) return '—';
  return date.toLocaleString('en-IN', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function toDayKey(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function SectionMessage({ message, isError = false, onRetry = null }) {
  return (
    <div
      className={`rounded-lg border px-4 py-5 text-center text-[12.5px] ${
        isError
          ? 'bg-[#FEF2F2] border-[#DC3545]/30 text-[#991B1B]'
          : 'bg-[#F8FAFC] border-[#CBD5E1] text-[#64748B]'
      }`}
    >
      <p>{message}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="mt-2.5 inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium text-[#1765C5] bg-white border border-[#3478D5] hover:bg-[#1765C5] hover:text-white transition cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Retry
        </button>
      )}
    </div>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const [periodKey, setPeriodKey] = useState('30d');
  const [trendMode, setTrendMode] = useState('daily');
  const [reloadNonce, setReloadNonce] = useState(0);

  const [state, setState] = useState({
    loading: true,
    complaints: [],
    complaintsError: null,
    investigations: [],
    investigationsError: null,
    threats: [],
    threatsError: null,
    classificationLatest: null,
    threatLatest: null,
    websiteFindings: [],
    paymentFindings: [],
    findingsError: null,
    agents: [],
    agentsError: null,
    systemStatus: null,
    systemError: null,
    orchestratorStatus: null,
  });

  const handleRefresh = useCallback(() => {
    setReloadNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    let active = true;
    setState((prev) => ({ ...prev, loading: true }));

    Promise.allSettled([
      cyberPatrolApi.getSystemStatus(),
      cyberPatrolApi.listComplaints('?limit=500'),
      cyberPatrolApi.listInvestigations('?limit=500'),
      cyberPatrolApi.listThreats(),
      cyberPatrolApi.listClassificationResults('?limit=1'),
      cyberPatrolApi.listThreatResults('?limit=1'),
      cyberPatrolApi.listWebsiteFindings('?limit=50'),
      cyberPatrolApi.listPaymentFindings('?limit=50'),
      cyberPatrolApi.getAgentsStatus(),
      cyberPatrolApi.getOrchestratorStatus(),
    ]).then(
      ([
        sysRes,
        compRes,
        invRes,
        threatRes,
        crRes,
        tiRes,
        wiRes,
        piRes,
        agentRes,
        orchRes,
      ]) => {
        if (!active) return;
        const specialistAllFailed =
          crRes.status === 'rejected' &&
          tiRes.status === 'rejected' &&
          wiRes.status === 'rejected' &&
          piRes.status === 'rejected';
        setState({
          loading: false,
          systemStatus: sysRes.status === 'fulfilled' ? sysRes.value : null,
          systemError:
            sysRes.status === 'rejected'
              ? sysRes.reason?.message || 'Failed to load system counts'
              : null,
          complaints: compRes.status === 'fulfilled' ? compRes.value : [],
          complaintsError:
            compRes.status === 'rejected'
              ? compRes.reason?.message || 'Failed to load complaints'
              : null,
          investigations: invRes.status === 'fulfilled' ? invRes.value : [],
          investigationsError:
            invRes.status === 'rejected'
              ? invRes.reason?.message || 'Failed to load investigations'
              : null,
          threats: threatRes.status === 'fulfilled' ? threatRes.value : [],
          threatsError:
            threatRes.status === 'rejected'
              ? threatRes.reason?.message || 'Failed to load threat records'
              : null,
          classificationLatest:
            crRes.status === 'fulfilled' ? crRes.value?.items?.[0] || null : null,
          threatLatest:
            tiRes.status === 'fulfilled' ? tiRes.value?.items?.[0] || null : null,
          websiteFindings:
            wiRes.status === 'fulfilled' ? wiRes.value?.items || [] : [],
          paymentFindings:
            piRes.status === 'fulfilled' ? piRes.value?.items || [] : [],
          findingsError: specialistAllFailed
            ? 'Failed to load specialist intelligence findings'
            : null,
          agents: agentRes.status === 'fulfilled' ? agentRes.value : [],
          agentsError:
            agentRes.status === 'rejected'
              ? agentRes.reason?.message || 'Failed to load AI agent statuses'
              : null,
          orchestratorStatus:
            orchRes.status === 'fulfilled' ? orchRes.value : null,
        });
      }
    );

    return () => {
      active = false;
    };
  }, [reloadNonce]);

  const cutoffMs = useMemo(() => {
    const days = PERIOD_DAYS[periodKey] || 30;
    return Date.now() - days * 24 * 60 * 60 * 1000;
  }, [periodKey]);

  const complaintsInPeriod = useMemo(() => {
    return state.complaints.filter((item) => {
      const dt = parseIsoDate(item.created_at);
      return !dt || dt.getTime() >= cutoffMs;
    });
  }, [state.complaints, cutoffMs]);

  const casesInPeriod = useMemo(() => {
    return state.investigations.filter((item) => {
      const dt = parseIsoDate(item.updated_at || item.created_at);
      return !dt || dt.getTime() >= cutoffMs;
    });
  }, [state.investigations, cutoffMs]);

  const caseMetrics = useMemo(() => {
    const activeCases = casesInPeriod.filter(
      (c) => c.case_status !== 'Resolved' && c.case_status !== 'Closed'
    );
    const inProgressCases = casesInPeriod.filter(
      (c) => c.case_status === 'Active Investigation' || c.case_status === 'In Progress'
    );
    const highRiskCases = casesInPeriod.filter(
      (c) => c.risk_level === 'High' || c.risk_level === 'Critical'
    );
    const resolvedCases = casesInPeriod.filter(
      (c) => c.case_status === 'Resolved' || c.case_status === 'Closed'
    );
    return {
      activeCount: activeCases.length,
      inProgressCount: inProgressCases.length,
      highRiskCount: highRiskCases.length,
      resolvedCount: resolvedCases.length,
    };
  }, [casesInPeriod]);

  const totalComplaintsDisplay = useMemo(() => {
    if (state.loading) return '...';
    if (state.complaintsError) {
      if (state.systemStatus?.counts?.complaints !== undefined) {
        return String(state.systemStatus.counts.complaints);
      }
      return '—';
    }
    return complaintsInPeriod.length.toLocaleString('en-IN');
  }, [state.loading, state.complaintsError, state.systemStatus, complaintsInPeriod.length]);

  const statCards = useMemo(
    () => [
      {
        id: 'total',
        title: 'Total Complaints',
        value: totalComplaintsDisplay,
        icon: FileText,
        accentClass: 'text-[#1765C5] bg-[#EAF3FF] border-[#3478D5]/40',
      },
      {
        id: 'active',
        title: 'Active Investigations',
        value: state.loading
          ? '...'
          : state.investigationsError
          ? '—'
          : caseMetrics.activeCount.toLocaleString('en-IN'),
        icon: Search,
        accentClass: 'text-[#1765C5] bg-[#EAF3FF] border-[#3478D5]/40',
      },
      {
        id: 'highRisk',
        title: 'High-Risk Cases',
        value: state.loading
          ? '...'
          : state.investigationsError
          ? '—'
          : caseMetrics.highRiskCount.toLocaleString('en-IN'),
        icon: ShieldAlert,
        accentClass: 'text-[#DC3545] bg-[#FEF2F2] border-[#DC3545]/30',
      },
      {
        id: 'resolved',
        title: 'Resolved Cases',
        value: state.loading
          ? '...'
          : state.investigationsError
          ? '—'
          : caseMetrics.resolvedCount.toLocaleString('en-IN'),
        icon: CheckCircle2,
        accentClass: 'text-[#198754] bg-[#ECFDF5] border-[#198754]/30',
      },
    ],
    [totalComplaintsDisplay, state.loading, state.investigationsError, caseMetrics]
  );

  const trendSeries = useMemo(() => {
    if (trendMode === 'daily') {
      const buckets = [];
      const byDay = {};
      const now = new Date();
      for (let i = 6; i >= 0; i -= 1) {
        const d = new Date(now);
        d.setHours(0, 0, 0, 0);
        d.setDate(d.getDate() - i);
        const key = toDayKey(d);
        const item = {
          key,
          label: d.toLocaleDateString('en-IN', { day: '2-digit', month: 'short' }),
          complaints: 0,
          investigated: 0,
        };
        buckets.push(item);
        byDay[key] = item;
      }

      for (const comp of state.complaints) {
        const dt = parseIsoDate(comp.created_at);
        if (!dt) continue;
        const bucket = byDay[toDayKey(dt)];
        if (bucket) bucket.complaints += 1;
      }
      for (const inv of state.investigations) {
        const dt = parseIsoDate(inv.updated_at || inv.created_at);
        if (!dt) continue;
        const bucket = byDay[toDayKey(dt)];
        if (bucket) bucket.investigated += 1;
      }
      return buckets;
    }

    const weeks = [];
    const nowMs = Date.now();
    const weekMs = 7 * 24 * 60 * 60 * 1000;
    for (let idx = 0; idx < 4; idx += 1) {
      const startMs = nowMs - (4 - idx) * weekMs;
      const endMs = nowMs - (3 - idx) * weekMs;
      let complaintsCount = 0;
      let investigatedCount = 0;

      for (const comp of state.complaints) {
        const dt = parseIsoDate(comp.created_at);
        if (dt && dt.getTime() >= startMs && dt.getTime() < endMs) {
          complaintsCount += 1;
        }
      }
      for (const inv of state.investigations) {
        const dt = parseIsoDate(inv.updated_at || inv.created_at);
        if (dt && dt.getTime() >= startMs && dt.getTime() < endMs) {
          investigatedCount += 1;
        }
      }

      weeks.push({
        label: `Week ${idx + 1}`,
        complaints: complaintsCount,
        investigated: investigatedCount,
      });
    }
    return weeks;
  }, [trendMode, state.complaints, state.investigations]);

  const hasTrendActivity = useMemo(
    () => trendSeries.some((pt) => pt.complaints > 0 || pt.investigated > 0),
    [trendSeries]
  );

  const riskDistribution = useMemo(() => {
    const total = casesInPeriod.length;
    if (total === 0) return [];
    const highCount = casesInPeriod.filter(
      (c) => c.risk_level === 'High' || c.risk_level === 'Critical'
    ).length;
    const medCount = casesInPeriod.filter((c) => c.risk_level === 'Medium').length;
    const lowCount = Math.max(0, total - highCount - medCount);

    const highPct = Math.round((highCount / total) * 100);
    const medPct = Math.round((medCount / total) * 100);
    const lowPct = Math.max(0, 100 - highPct - medPct);

    return [
      { name: 'High Risk', value: highPct, count: highCount, color: '#DC3545' },
      { name: 'Medium Risk', value: medPct, count: medCount, color: '#F59E0B' },
      { name: 'Low Risk', value: lowPct, count: lowCount, color: '#198754' },
    ];
  }, [casesInPeriod]);

  const caseCodeById = useMemo(() => {
    const map = {};
    for (const c of state.investigations) {
      map[c.id] = c.case_code;
    }
    return map;
  }, [state.investigations]);

  const { criticalAlerts, excludedDemoCount } = useMemo(() => {
    const items = [];
    const seenKeys = new Set();
    const coveredSourceIds = new Set();
    let demoFiltered = 0;

    // 1. Consolidated Classification & Reporting findings (already cross-agent deduplicated)
    const consolidated = state.classificationLatest?.consolidated_findings || [];
    for (const cf of consolidated) {
      for (const sid of cf.source_finding_ids || []) {
        coveredSourceIds.add(sid);
      }
      if (isDemoOrExcludedFinding(cf)) {
        demoFiltered += 1;
        continue;
      }
      const primaryProv = (cf.provenance_chain && cf.provenance_chain[0]) || {};
      const severity = primaryProv.preliminary_risk_level || 'Medium';
      const dedupKey = `title:${String(cf.title || '').toLowerCase()}|ind:${(cf.masked_indicators || []).join(',')}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);
      items.push({
        id: `ccf-${cf.item_code}`,
        severity,
        score: primaryProv.risk_score ?? null,
        verificationTag: deriveVerificationTag(cf),
        title: cf.title,
        description: cf.description,
        caseCode: (cf.related_cases && cf.related_cases[0]) || null,
        sourceLabel: cf.source_agent,
      });
    }

    // 2. Specialist findings not yet covered by latest consolidated report (deduplicated)
    const specialistPool = [
      ...(state.websiteFindings || []).map((f) => ({
        ...f,
        _agent: 'Website Investigation',
        _time: formatDateTime(f.created_at),
      })),
      ...(state.paymentFindings || []).map((f) => ({
        ...f,
        _agent: 'Payment Intelligence & Risk',
        _time: formatDateTime(f.created_at),
      })),
      ...((state.threatLatest?.findings || []).map((f) => ({
        ...f,
        _agent: 'Threat Intelligence',
        _time: formatDateTime(state.threatLatest?.created_at),
      }))),
    ];

    for (const f of specialistPool) {
      if (isDemoOrExcludedFinding(f)) {
        demoFiltered += 1;
        continue;
      }
      if (f.finding_id && coveredSourceIds.has(f.finding_id)) {
        continue;
      }
      const indicatorKey = f.domain || f.masked_identifier || '';
      const dedupKey = `spec:${String(f.title || '').toLowerCase()}|ind:${indicatorKey.toLowerCase()}|cases:${(f.related_cases || []).join(',')}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      items.push({
        id: `${f._agent}-${f.finding_id}-${(f.related_cases || []).join('-')}`,
        severity: f.preliminary_risk_level || 'Low',
        score: f.risk_score ?? null,
        verificationTag: deriveVerificationTag(f),
        title: f.title,
        description: f.description,
        caseCode: (f.related_cases && f.related_cases[0]) || null,
        sourceLabel: f._time && f._time !== '—' ? `${f._agent} · ${f._time}` : f._agent,
      });
    }

    // 3. Non-demo ThreatIntelligenceRecord items only (exclude seeded/sample schema rows)
    for (const threat of state.threats) {
      if (isDemoOrInformationalThreatRecord(threat)) {
        demoFiltered += 1;
        continue;
      }
      const dedupKey = `thr:${String(threat.indicator || '').toLowerCase()}|cat:${String(threat.threat_category || '').toLowerCase()}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);
      items.push({
        id: `thr-${threat.record_code}`,
        severity: threat.severity || 'Medium',
        score: null,
        verificationTag: { label: 'Recorded Threat · Unverified', variant: 'slate' },
        title: `${threat.threat_category} — ${threat.indicator}`,
        description: threat.summary,
        caseCode: threat.case_id ? caseCodeById[threat.case_id] || null : null,
        sourceLabel: formatDateTime(threat.observed_at),
      });
    }

    items.sort((a, b) => {
      const rankDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
      if (rankDiff !== 0) return rankDiff;
      return (b.score || 0) - (a.score || 0);
    });

    return { criticalAlerts: items, excludedDemoCount: demoFiltered };
  }, [
    state.classificationLatest,
    state.websiteFindings,
    state.paymentFindings,
    state.threatLatest,
    state.threats,
    caseCodeById,
  ]);

  const llmProviderInfo = state.orchestratorStatus?.llm_provider || null;
  const agentSubtitle = useMemo(() => {
    if (state.loading) return 'Loading six-agent orchestration telemetry from FastAPI backend...';
    if (state.agentsError) return 'Unable to retrieve six-agent status from backend';
    if (llmProviderInfo) {
      if (llmProviderInfo.active) {
        return `Six-agent orchestration architecture · LLM-assisted mode (${llmProviderInfo.model})`;
      }
      return llmProviderInfo.api_key_configured
        ? 'Six-agent orchestration architecture · Deterministic workflow mode (LLM_ENABLED=false)'
        : 'Six-agent orchestration architecture · Deterministic workflow mode (LLM disabled)';
    }
    return 'Six-agent orchestration architecture · Deterministic execution statuses from database logs';
  }, [state.loading, state.agentsError, llmProviderInfo]);

  const anyBackendError = Boolean(
    state.complaintsError ||
      state.investigationsError ||
      state.threatsError ||
      state.findingsError ||
      state.agentsError
  );

  const allBackendFailed = Boolean(
    state.complaintsError &&
      state.investigationsError &&
      state.threatsError &&
      state.findingsError &&
      state.agentsError
  );

  return (
    <div className="space-y-4">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-[22px] font-bold text-[#17365D] tracking-tight">
              Intelligence Overview
            </h1>
            {state.loading ? (
              <PillBadge variant="slate">LOADING</PillBadge>
            ) : allBackendFailed ? (
              <PillBadge variant="red">BACKEND OFFLINE</PillBadge>
            ) : anyBackendError ? (
              <PillBadge variant="amber">PARTIAL SYNC</PillBadge>
            ) : (
              <PillBadge variant="blue">LIVE BACKEND</PillBadge>
            )}
          </div>
          <p className="text-[12.5px] text-[#64748B] mt-0.5">
            Operational cybercrime intelligence summary — Tamil Nadu Police Cyber Crime Wing
          </p>
        </div>

        <div className="flex items-center gap-2">
          {anyBackendError && !state.loading && (
            <button
              type="button"
              onClick={handleRefresh}
              className="cp-input inline-flex items-center gap-1.5 px-3 py-2 text-[12.5px] font-medium text-[#1765C5] hover:bg-[#EAF3FF] cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Retry
            </button>
          )}

          <div className="relative inline-flex items-center">
            <Calendar className="w-4 h-4 text-[#1765C5] absolute left-3 pointer-events-none" />
            <select
              aria-label="Select dashboard reporting period"
              value={periodKey}
              onChange={(e) => setPeriodKey(e.target.value)}
              className="cp-input appearance-none pl-9 pr-8 py-2 text-[13px] font-medium cursor-pointer"
            >
              <option value="7d">Last 7 Days</option>
              <option value="30d">Last 30 Days</option>
              <option value="90d">Last 90 Days</option>
            </select>
            <ChevronRight className="w-4 h-4 text-[#64748B] absolute right-2.5 pointer-events-none" />
          </div>
        </div>
      </div>

      {/* Top 4 Compact Metric Panels */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {statCards.map((stat) => (
          <StatCard
            key={stat.id}
            title={stat.title}
            value={stat.value}
            icon={stat.icon}
            accentClass={stat.accentClass}
          />
        ))}
      </div>

      {/* Middle Row: A. Investigation Trends + B. Risk Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <Panel
          title="Investigation Trends"
          subtitle="Complaint intake vs updated investigations from database timestamps"
          icon={BarChart2}
          className="lg:col-span-7"
          headerRight={
            <select
              aria-label="Investigation trends granularity"
              value={trendMode}
              onChange={(e) => setTrendMode(e.target.value)}
              className="cp-input px-2.5 py-1 text-xs font-medium cursor-pointer"
            >
              <option value="daily">Daily Activity (7D)</option>
              <option value="weekly">Weekly Activity (4W)</option>
            </select>
          }
        >
          {state.loading ? (
            <SectionMessage message="Loading investigation trend timestamps from backend..." />
          ) : state.complaintsError && state.investigationsError ? (
            <SectionMessage
              isError
              message="Unable to load complaint and investigation trend data from backend."
              onRetry={handleRefresh}
            />
          ) : !hasTrendActivity ? (
            <SectionMessage message="No complaint or investigation activity recorded in this reporting window." />
          ) : (
            <InvestigationTrendChart data={trendSeries} />
          )}
        </Panel>

        <Panel
          title="Risk Distribution"
          subtitle="Case severity breakdown across reporting period"
          icon={ShieldCheck}
          className="lg:col-span-5"
        >
          {state.loading ? (
            <SectionMessage message="Loading case risk distribution..." />
          ) : state.investigationsError ? (
            <SectionMessage
              isError
              message={state.investigationsError}
              onRetry={handleRefresh}
            />
          ) : riskDistribution.length === 0 ? (
            <SectionMessage message="No investigation cases found in this period to compute risk distribution." />
          ) : (
            <RiskDonutChart data={riskDistribution} />
          )}
        </Panel>
      </div>

      {/* Lower Row: C. Recent Investigations + E. Critical Intelligence Alerts */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* C. Recent Investigations */}
        <Panel
          title="Recent Investigations"
          subtitle={
            state.loading
              ? 'Loading active Tamil Nadu cybercrime dossiers...'
              : state.investigationsError
              ? 'Investigation query unavailable'
              : `${caseMetrics.inProgressCount} in progress · ${caseMetrics.activeCount} active · ${caseMetrics.resolvedCount} resolved`
          }
          className="xl:col-span-8"
          noPadding
          headerRight={
            <Link
              to="/investigations"
              className="inline-flex items-center gap-1 text-xs font-semibold text-white hover:text-[#D1DFEF] hover:underline"
            >
              View All <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          }
        >
          {state.loading ? (
            <div className="p-4">
              <SectionMessage message="Loading investigation dossiers from backend..." />
            </div>
          ) : state.investigationsError ? (
            <div className="p-4">
              <SectionMessage
                isError
                message={state.investigationsError}
                onRetry={handleRefresh}
              />
            </div>
          ) : state.investigations.length === 0 ? (
            <div className="p-4">
              <SectionMessage message="No investigation cases found in the database." />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase tracking-wider">
                    <th className="py-2.5 px-4">Case ID</th>
                    <th className="py-2.5 px-3">Category</th>
                    <th className="py-2.5 px-3">District</th>
                    <th className="py-2.5 px-3">Risk Score</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Last Updated</th>
                    <th className="py-2.5 px-4 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EAF3FF] text-[13px] bg-white">
                  {state.investigations.slice(0, 6).map((row) => (
                    <tr key={row.case_code} className="hover:bg-[#EAF3FF]/50 transition-colors">
                      <td className="py-2.5 px-4 font-mono font-semibold text-[#1765C5] whitespace-nowrap">
                        {row.case_code}
                      </td>
                      <td className="py-2.5 px-3 text-[#17365D] whitespace-nowrap">
                        {row.category}
                      </td>
                      <td className="py-2.5 px-3 text-[#64748B] whitespace-nowrap">
                        {row.district}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <RiskScoreText score={row.risk_score} level={row.risk_level} />
                          <RiskDotStatus level={row.risk_level} />
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <PillBadge
                          variant={
                            row.case_status === 'Resolved' || row.case_status === 'Closed'
                              ? 'green'
                              : row.case_status === 'Awaiting Review'
                              ? 'amber'
                              : 'blue'
                          }
                        >
                          {row.case_status}
                        </PillBadge>
                      </td>
                      <td className="py-2.5 px-3 text-xs text-[#64748B] whitespace-nowrap">
                        {formatDateTime(row.updated_at || row.created_at)}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() =>
                            navigate(`/investigations?tab=detail&case=${row.case_code}`)
                          }
                          className="px-2.5 py-1 rounded-md text-xs font-medium text-[#1765C5] bg-white border border-[#3478D5] hover:bg-[#1765C5] hover:text-white transition cursor-pointer"
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        {/* E. Critical Intelligence Alerts */}
        <Panel
          title="Critical Intelligence Alerts"
          subtitle="Verified-tier & genuine complaint findings (demo records & DB notices excluded)"
          icon={AlertTriangle}
          className="xl:col-span-4"
          headerRight={
            <Link
              to="/intelligence?tab=feed"
              className="inline-flex items-center gap-1 text-xs font-semibold text-white hover:text-[#D1DFEF] hover:underline"
            >
              Feed <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          }
        >
          {state.loading ? (
            <SectionMessage message="Loading genuine complaint-derived alerts..." />
          ) : state.threatsError && state.findingsError ? (
            <SectionMessage
              isError
              message="Unable to load intelligence alerts from backend."
              onRetry={handleRefresh}
            />
          ) : criticalAlerts.length === 0 ? (
            <SectionMessage
              message={
                excludedDemoCount > 0
                  ? `No genuine critical alerts flagged (${excludedDemoCount} seeded demo/excluded item(s) filtered out).`
                  : 'No genuine complaint-derived alerts currently flagged.'
              }
            />
          ) : (
            <div className="space-y-2.5">
              {(state.threatsError || state.findingsError) && (
                <p className="text-[11px] text-[#B45309] bg-[#FEF3C7]/60 border border-[#F59E0B]/40 rounded px-2.5 py-1.5">
                  Partial alert feed loaded ({state.threatsError || state.findingsError}).
                </p>
              )}
              {criticalAlerts.map((alert) => (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() =>
                    navigate(
                      alert.caseCode
                        ? `/investigations?tab=detail&case=${alert.caseCode}`
                        : '/intelligence?tab=feed'
                    )
                  }
                  className="w-full text-left cp-panel-compact p-3 hover:border-[#1765C5] hover:bg-[#EAF3FF] transition cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-1.5 flex-wrap">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <PillBadge
                        variant={
                          alert.severity === 'Critical'
                            ? 'red'
                            : alert.severity === 'High'
                            ? 'amber'
                            : 'blue'
                        }
                      >
                        {alert.severity}
                        {alert.score !== null ? ` (${alert.score})` : ''}
                      </PillBadge>
                      <PillBadge variant={alert.verificationTag.variant}>
                        {alert.verificationTag.label}
                      </PillBadge>
                    </div>
                    <span className="text-[10.5px] font-mono text-[#64748B]">
                      {alert.sourceLabel}
                    </span>
                  </div>
                  <div className="text-[12.5px] font-semibold text-[#17365D] mt-1.5">
                    {alert.title}
                  </div>
                  <p className="text-[11.5px] text-[#64748B] mt-0.5 leading-snug line-clamp-2">
                    {alert.description}
                  </p>
                </button>
              ))}
              {excludedDemoCount > 0 && (
                <p className="text-[11px] text-[#64748B] pt-1">
                  Excluded {excludedDemoCount} seeded demo/sample or artifact integrity record(s) from threat alerts.
                </p>
              )}
            </div>
          )}
        </Panel>
      </div>

      {/* D. AI Agent Status (6 Agents Compact Monitoring Table) */}
      <Panel
        title="AI Agent Status"
        subtitle={agentSubtitle}
        icon={Cpu}
        noPadding
        headerRight={
          <Link
            to="/intelligence?tab=agents"
            className="inline-flex items-center gap-1 text-xs font-semibold text-white hover:text-[#D1DFEF] hover:underline"
          >
            Agent Monitor <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        }
      >
        {state.loading ? (
          <div className="p-4">
            <SectionMessage message="Loading six-agent status from backend..." />
          </div>
        ) : state.agentsError ? (
          <div className="p-4">
            <SectionMessage
              isError
              message={state.agentsError}
              onRetry={handleRefresh}
            />
          </div>
        ) : state.agents.length === 0 ? (
          <div className="p-4">
            <SectionMessage message="No AI agent status entries returned by backend." />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase tracking-wider">
                  <th className="py-2.5 px-4">Agent Name</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Execution Mode</th>
                  <th className="py-2.5 px-3">Current Task</th>
                  <th className="py-2.5 px-4 text-right">Last Execution</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                {state.agents.map((agent) => (
                  <tr key={agent.agent_id} className="hover:bg-[#EAF3FF]/50 transition-colors">
                    <td className="py-2.5 px-4 font-semibold text-[#17365D] whitespace-nowrap">
                      {agent.agent_name}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <AgentStatusBadge status={agent.status} />
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <PillBadge
                        variant={
                          agent.execution_mode === 'llm_assisted' ? 'amber' : 'slate'
                        }
                      >
                        {agent.execution_mode}
                      </PillBadge>
                    </td>
                    <td className="py-2.5 px-3 text-[#64748B]">{agent.current_task}</td>
                    <td className="py-2.5 px-4 text-right font-mono text-[11.5px] text-[#64748B] whitespace-nowrap">
                      {formatDateTime(agent.last_execution)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
