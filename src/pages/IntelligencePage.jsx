import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  BrainCircuit,
  Cpu,
  Database,
  GitCompareArrows,
  Map as MapIcon,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { DemoBadge, Panel } from '../components/ui/Panel';
import { Tabs } from '../components/ui/Tabs';
import { PillBadge } from '../components/ui/StatusBadge';
import { TamilNaduHeatMap } from '../components/maps/TamilNaduHeatMap';
import { AgentMonitorPanel } from '../components/agents/AgentMonitorPanel';
import { CorrelationNetworkGraph } from '../components/graphs/CorrelationNetworkGraph';
import { cyberPatrolApi } from '../services/apiClient';

const RISK_ORDER = { Critical: 4, High: 3, Medium: 2, Low: 1, None: 0 };

function higherRisk(a, b) {
  return (RISK_ORDER[a] || 0) >= (RISK_ORDER[b] || 0) ? a : b;
}

function formatInr(amount) {
  const num = Number(amount || 0);
  if (!Number.isFinite(num) || num <= 0) return '₹0';
  return `₹${num.toLocaleString('en-IN')}`;
}

function formatIsoDateTime(value) {
  if (!value) return 'N/A';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toISOString().replace('T', ' ').slice(0, 16);
}

function getTierBadgeMeta(item) {
  const fvs = String(item.factual_verification_status || '').toLowerCase();
  const tier = String(item.evidence_tier || '').toLowerCase();
  const vs = String(item.verification_status || '').toLowerCase();
  const et = String(item.evidence_type || '').toLowerCase();

  if (fvs === 'demo_reference_only' || et === 'demo_reference' || vs.includes('demo reference')) {
    return { label: 'Demo Record (Excluded)', variant: 'slate', isDemo: true };
  }
  if (fvs === 'empty_artifact_no_content') {
    return { label: 'Empty Artifact (Re-upload Required)', variant: 'amber', isDemo: false };
  }
  if (tier === 'confirmed_observation' || fvs === 'confirmed_observation') {
    return { label: 'Confirmed Observation', variant: 'green', isDemo: false };
  }
  if (tier === 'exact_identifier_match' || fvs === 'exact_identifier_match') {
    return { label: 'Exact Match (Ext. Unverified)', variant: 'blue', isDemo: false };
  }
  if (tier === 'heuristic_signal' || et === 'heuristic_url_pattern' || fvs === 'heuristic_indicator_only') {
    return { label: 'Heuristic Signal (Unverified)', variant: 'amber', isDemo: false };
  }
  return { label: 'Unverified Finding', variant: 'amber', isDemo: false };
}

function isDemoThreatRecord(record) {
  const summary = String(record?.summary || '').toLowerCase();
  const hits = String(record?.blacklist_hits || '').toLowerCase();
  const feed = String(record?.source_feed || '').toLowerCase();
  return (
    summary.includes('sample threat intelligence') ||
    summary.includes('awaiting live feed') ||
    hits.includes('(sample)') ||
    feed.includes('schema')
  );
}

function isDemoIndicatorRecord(ind) {
  const conf = String(ind?.confidence_label || '').toLowerCase();
  return Boolean(ind?.is_demo_record) || conf === 'demo record' || ind?.record_origin === 'demo';
}

export function IntelligencePage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [activeTab, setActiveTab] = useState(searchParams.get('tab') || 'map');
  const [selectedDistrict, setSelectedDistrict] = useState(null);

  // Filters for Tab 2
  const [feedSearch, setFeedSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('All');
  const [indicatorSearch, setIndicatorSearch] = useState('');
  const [indicatorTypeFilter, setIndicatorTypeFilter] = useState('All');
  const [includeDemoIndicators, setIncludeDemoIndicators] = useState(true);

  // Live Backend State
  const [loading, setLoading] = useState(true);
  const [loadWarnings, setLoadWarnings] = useState([]);
  const [complaints, setComplaints] = useState([]);
  const [investigations, setInvestigations] = useState([]);
  const [indicators, setIndicators] = useState([]);
  const [threats, setThreats] = useState([]);
  const [threatLatest, setThreatLatest] = useState(null);
  const [threatCorrelations, setThreatCorrelations] = useState({ analysis_code: null, items: [] });
  const [websiteFindings, setWebsiteFindings] = useState({ analysis_code: null, items: [] });
  const [paymentLatest, setPaymentLatest] = useState(null);
  const [paymentCorrelations, setPaymentCorrelations] = useState({ analysis_code: null, items: [] });
  const [paymentFindings, setPaymentFindings] = useState({ analysis_code: null, items: [] });
  const [classificationLatest, setClassificationLatest] = useState(null);
  const [healthStatus, setHealthStatus] = useState(null);
  const [systemStatus, setSystemStatus] = useState(null);
  const [verifyingFindingId, setVerifyingFindingId] = useState('');
  const [verifyNotice, setVerifyNotice] = useState('');

  const loadIntelligenceData = useCallback(async () => {
    setLoading(true);
    setLoadWarnings([]);

    const jobs = [
      { key: 'complaints', fn: () => cyberPatrolApi.listComplaints('?limit=500') },
      { key: 'investigations', fn: () => cyberPatrolApi.listInvestigations('?limit=500') },
      { key: 'indicators', fn: () => cyberPatrolApi.listIndicators() },
      { key: 'threats', fn: () => cyberPatrolApi.listThreats() },
      { key: 'threatResults', fn: () => cyberPatrolApi.listThreatResults('?limit=5') },
      { key: 'threatCorrelations', fn: () => cyberPatrolApi.listThreatCorrelations('?limit=50') },
      { key: 'websiteFindings', fn: () => cyberPatrolApi.listWebsiteFindings('?limit=50') },
      { key: 'paymentResults', fn: () => cyberPatrolApi.listPaymentResults('?limit=5') },
      { key: 'paymentCorrelations', fn: () => cyberPatrolApi.listPaymentCorrelations('?limit=50') },
      { key: 'paymentFindings', fn: () => cyberPatrolApi.listPaymentFindings('?limit=50') },
      { key: 'classificationResults', fn: () => cyberPatrolApi.listClassificationResults('?limit=1') },
      { key: 'health', fn: () => cyberPatrolApi.getHealth() },
      { key: 'systemStatus', fn: () => cyberPatrolApi.getSystemStatus() },
    ];

    const results = await Promise.allSettled(jobs.map((j) => j.fn()));
    const warnings = [];

    const unwrap = (idx, fallback) => {
      const r = results[idx];
      if (r.status === 'fulfilled') return r.value ?? fallback;
      warnings.push(`${jobs[idx].key}: ${r.reason?.message || 'request failed'}`);
      return fallback;
    };

    const cmpList = unwrap(0, []);
    const invList = unwrap(1, []);
    const indList = unwrap(2, []);
    const thrList = unwrap(3, []);
    const thrRes = unwrap(4, { items: [] });
    const thrCorr = unwrap(5, { analysis_code: null, items: [] });
    const webFnd = unwrap(6, { analysis_code: null, items: [] });
    const payRes = unwrap(7, { items: [] });
    const payCorr = unwrap(8, { analysis_code: null, items: [] });
    const payFnd = unwrap(9, { analysis_code: null, items: [] });
    const clsRes = unwrap(10, { items: [] });
    const healthRes = unwrap(11, null);
    const sysRes = unwrap(12, null);

    setComplaints(Array.isArray(cmpList) ? cmpList : []);
    setInvestigations(Array.isArray(invList) ? invList : []);
    setIndicators(Array.isArray(indList) ? indList : []);
    setThreats(Array.isArray(thrList) ? thrList : []);
    setThreatLatest(Array.isArray(thrRes?.items) && thrRes.items.length > 0 ? thrRes.items[0] : null);
    setThreatCorrelations(thrCorr || { analysis_code: null, items: [] });
    setWebsiteFindings(webFnd || { analysis_code: null, items: [] });
    setPaymentLatest(Array.isArray(payRes?.items) && payRes.items.length > 0 ? payRes.items[0] : null);
    setPaymentCorrelations(payCorr || { analysis_code: null, items: [] });
    setPaymentFindings(payFnd || { analysis_code: null, items: [] });
    setClassificationLatest(
      Array.isArray(clsRes?.items) && clsRes.items.length > 0 ? clsRes.items[0] : null
    );
    setHealthStatus(healthRes);
    setSystemStatus(sysRes);
    setLoadWarnings(warnings);
    setLoading(false);
  }, []);

  useEffect(() => {
    loadIntelligenceData();
  }, [loadIntelligenceData]);

  useEffect(() => {
    const tabParam = searchParams.get('tab');
    if (tabParam) setActiveTab(tabParam);
  }, [searchParams]);

  const handleTabChange = (tabId) => {
    setActiveTab(tabId);
    const next = new URLSearchParams(searchParams);
    next.set('tab', tabId);
    setSearchParams(next);
  };

  // Tab 1: Category Intelligence aggregated strictly from live DB complaints & cases
  const categoryStats = useMemo(() => {
    const invById = new Map();
    investigations.forEach((inv) => invById.set(inv.id, inv));

    const byCat = new Map();
    for (const c of complaints) {
      const cat = String(c.category || 'Uncategorized').trim();
      if (!byCat.has(cat)) {
        byCat.set(cat, {
          category: cat,
          cases: 0,
          totalLossInr: 0,
          linkedCaseIds: new Set(),
          riskLevel: 'Low',
        });
      }
      const entry = byCat.get(cat);
      entry.cases += 1;
      entry.totalLossInr += Number(c.loss_amount_inr || 0);
      if (c.case_id) {
        entry.linkedCaseIds.add(c.case_id);
        const linked = invById.get(c.case_id);
        if (linked?.risk_level) {
          entry.riskLevel = higherRisk(entry.riskLevel, linked.risk_level);
        }
      }
      if (c.priority) {
        entry.riskLevel = higherRisk(entry.riskLevel, c.priority);
      }
    }

    return Array.from(byCat.values())
      .map((row) => ({
        category: row.category,
        cases: row.cases,
        totalLossInr: row.totalLossInr,
        linkedInvestigations: row.linkedCaseIds.size,
        riskLevel: row.riskLevel,
      }))
      .sort((a, b) => b.cases - a.cases || b.totalLossInr - a.totalLossInr);
  }, [complaints, investigations]);

  // Tab 2: Deduplicated Consolidated + Specialist Findings (avoiding double-counting & isolating demo records)
  const { deduplicatedFindings, nonDemoFindingCount, demoExcludedCount } = useMemo(() => {
    const items = [];
    const coveredSourceIds = new Set();
    const seenKeys = new Set();

    const consolidated = classificationLatest?.consolidated_findings || [];
    for (const cf of consolidated) {
      const meta = getTierBadgeMeta(cf);
      (cf.source_finding_ids || []).forEach((sid) => coveredSourceIds.add(sid));
      const key = `${cf.source_agent}::${cf.title}`.toLowerCase();
      seenKeys.add(key);

      items.push({
        id: cf.item_code,
        sourceAgent: cf.source_agent,
        sourceIds: cf.source_finding_ids || [],
        title: cf.title,
        description: cf.description,
        relatedComplaints: cf.related_complaints || [],
        relatedCases: cf.related_cases || [],
        maskedIndicators: cf.masked_indicators || [],
        badge: meta,
        verificationStatus: cf.verification_status,
        specialistDifferences: cf.specialist_differences,
        recommendedAction: '',
      });
    }

    const appendSpecialist = (list, agentLabel) => {
      for (const f of list || []) {
        if (f.finding_id && coveredSourceIds.has(f.finding_id)) continue;
        const key = `${agentLabel}::${f.title}`.toLowerCase();
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);

        const meta = getTierBadgeMeta(f);
        items.push({
          id: f.finding_id || `${agentLabel}-${items.length + 1}`,
          sourceAgent: agentLabel,
          sourceIds: f.finding_id ? [f.finding_id] : [],
          title: f.title,
          description: f.description,
          relatedComplaints: f.related_complaints || [],
          relatedCases: f.related_cases || [],
          maskedIndicators: [],
          badge: meta,
          verificationStatus: f.verification_status,
          humanVerificationStatus: f.human_verification_status || '',
          latestReview: f.latest_review || null,
          analysisCode:
            agentLabel === 'Payment Intelligence & Risk'
              ? paymentFindings?.analysis_code || paymentLatest?.analysis_code || ''
              : '',
          preliminaryRiskLabel: `${f.preliminary_risk_level} (${f.risk_score}/100)`,
          recommendedAction: f.recommended_action || '',
        });
      }
    };

    appendSpecialist(threatLatest?.findings, 'Threat Intelligence');
    appendSpecialist(websiteFindings?.items, 'Website Investigation');
    appendSpecialist(paymentFindings?.items, 'Payment Intelligence & Risk');

    const demoCount = items.filter((i) => i.badge.isDemo).length;
    return {
      deduplicatedFindings: items,
      nonDemoFindingCount: items.length - demoCount,
      demoExcludedCount: demoCount,
    };
  }, [classificationLatest, threatLatest, websiteFindings, paymentFindings]);

  // Tab 2: Cross-Complaint Correlations & Heuristic Fraud Patterns (Threat + Payment)
  const correlationClusters = useMemo(() => {
    const clusters = [];

    for (const c of threatCorrelations?.items || []) {
      clusters.push({
        id: c.correlation_id,
        source: `Threat Intelligence (${threatCorrelations.analysis_code || 'Latest'})`,
        indicator: `${c.indicator_type}: ${c.masked_indicator}`,
        complaintCount: c.complaint_count,
        complaintCodes: c.complaint_codes || [],
        caseCodes: c.case_codes || [],
        districts: c.districts || [],
        crossDistrict: Boolean(c.cross_district),
        matchMethod: c.match_method,
        verificationStatus: c.verification_status,
        summary: c.evidence_summary,
        lossInr: null,
      });
    }

    for (const c of paymentCorrelations?.items || []) {
      clusters.push({
        id: c.correlation_id,
        source: `Payment Intelligence (${paymentCorrelations.analysis_code || 'Latest'})`,
        indicator: `${c.identifier_type}: ${c.masked_identifier}`,
        complaintCount: c.complaint_count,
        complaintCodes: c.complaint_codes || [],
        caseCodes: c.case_codes || [],
        districts: c.districts || [],
        crossDistrict: Boolean(c.cross_district),
        matchMethod: c.match_method,
        verificationStatus: c.verification_status,
        summary: c.evidence_summary,
        lossInr: c.cumulative_reported_loss_inr || 0,
      });
    }

    return clusters;
  }, [threatCorrelations, paymentCorrelations]);

  // Tab 2: Indicator Explorer (DB Indicators enriched with Threat Intelligence normalized status)
  const explorerIndicators = useMemo(() => {
    const normByCode = new Map();
    for (const ni of threatLatest?.normalized_indicators || []) {
      if (ni.indicator_code) normByCode.set(ni.indicator_code, ni);
    }

    const merged = indicators.map((ind) => {
      const norm = normByCode.get(ind.indicator_code);
      const isDemo = isDemoIndicatorRecord(ind) || Boolean(norm?.is_demo_record);
      return {
        code: ind.indicator_code,
        type: ind.indicator_type,
        value: ind.indicator_value,
        relationshipNote: ind.relationship_note,
        confidenceLabel: ind.confidence_label,
        status: ind.status,
        matchingStatus: norm?.matching_status || (isDemo ? 'demo_excluded' : 'reported_unverified'),
        correlationEligible: Boolean(norm?.correlation_eligible),
        externalVerified: Boolean(norm?.external_blacklist_verified),
        createdAt: ind.created_at,
        isDemo,
      };
    });

    const q = indicatorSearch.trim().toLowerCase();
    return merged.filter((item) => {
      if (!includeDemoIndicators && item.isDemo) return false;
      const matchType = indicatorTypeFilter === 'All' || item.type === indicatorTypeFilter;
      const matchQ =
        !q ||
        item.code.toLowerCase().includes(q) ||
        item.value.toLowerCase().includes(q) ||
        item.type.toLowerCase().includes(q) ||
        item.relationshipNote.toLowerCase().includes(q);
      return matchType && matchQ;
    });
  }, [indicators, threatLatest, indicatorSearch, indicatorTypeFilter, includeDemoIndicators]);

  const indicatorTypeOptions = useMemo(() => {
    const set = new Set();
    indicators.forEach((i) => i.indicator_type && set.add(i.indicator_type));
    return Array.from(set).sort();
  }, [indicators]);

  // Tab 2: Threat Intelligence Feed
  const filteredFeed = useMemo(() => {
    const q = feedSearch.trim().toLowerCase();
    return threats.filter((item) => {
      const matchSev = severityFilter === 'All' || item.severity === severityFilter;
      const matchQ =
        !q ||
        String(item.threat_category || '').toLowerCase().includes(q) ||
        String(item.indicator || '').toLowerCase().includes(q) ||
        String(item.summary || '').toLowerCase().includes(q);
      return matchSev && matchQ;
    });
  }, [threats, feedSearch, severityFilter]);

  const riskSynthesis = classificationLatest?.risk_synthesis || null;

  const backendConnected = Boolean(healthStatus?.status === 'ok' || systemStatus?.app_name);
  const dbConnected = Boolean(
    systemStatus?.database_connected ?? healthStatus?.database_connected
  );
  const externalStatusText = String(
    riskSynthesis?.external_verification_status ||
      threatLatest?.threat_risk_assessment?.external_reputation_status ||
      ''
  ).toLowerCase();
  const externalFeedsConnected =
    Boolean(externalStatusText) &&
    !externalStatusText.includes('unavailable') &&
    !externalStatusText.includes('offline') &&
    !externalStatusText.includes('not connected');

  const tabs = [
    { id: 'map', label: 'TN Heat Map & Categories', icon: MapIcon },
    { id: 'feed', label: 'AI Findings & Threat Feed', icon: Radar, count: nonDemoFindingCount },
    { id: 'agents', label: '6-Agent Architecture', icon: Cpu, count: 6 },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-[22px] font-bold text-[#17365D] tracking-tight">
              Cyber Intelligence &amp; Correlation
            </h1>
            <PillBadge variant="blue">
              Live DB ({complaints.length} Complaints &bull; {investigations.length} Cases)
            </PillBadge>
          </div>
          <p className="text-[12.5px] text-[#64748B] mt-0.5">
            District case distribution, deduplicated agent findings, normalized indicators, correlation network &amp; 6-agent status
          </p>
        </div>

        <button
          type="button"
          onClick={loadIntelligenceData}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-white border border-[#3478D5] text-[#1765C5] hover:bg-[#EAF3FF] transition cursor-pointer disabled:opacity-60"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          {loading ? 'Refreshing...' : 'Refresh Intelligence'}
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
        <div className="cp-panel-compact px-3 py-2 bg-white flex items-center justify-between gap-2 text-xs">
          <span className="text-[#64748B] font-medium">Backend Connectivity</span>
          <PillBadge variant={loading && !healthStatus ? 'slate' : backendConnected ? 'green' : 'red'}>
            {loading && !healthStatus ? 'Checking...' : backendConnected ? 'Connected' : 'Disconnected'}
          </PillBadge>
        </div>
        <div className="cp-panel-compact px-3 py-2 bg-white flex items-center justify-between gap-2 text-xs">
          <span className="text-[#64748B] font-medium">Intelligence Database</span>
          <PillBadge variant={loading && !systemStatus ? 'slate' : dbConnected ? 'green' : 'red'}>
            {loading && !systemStatus
              ? 'Checking...'
              : dbConnected
              ? `Connected${systemStatus?.database_backend ? ` (${systemStatus.database_backend})` : ''}`
              : 'Disconnected'}
          </PillBadge>
        </div>
        <div className="cp-panel-compact px-3 py-2 bg-white flex items-center justify-between gap-2 text-xs">
          <span className="text-[#64748B] font-medium">External Intelligence Feeds</span>
          <PillBadge variant={externalFeedsConnected ? 'green' : 'slate'}>
            {externalFeedsConnected ? 'Connected' : 'Not Connected'}
          </PillBadge>
        </div>
      </div>

      {loadWarnings.length > 0 && (
        <div className="cp-panel p-3 border-[#F59E0B] bg-[#FFFBEB] text-xs text-[#92400E] flex items-start gap-2">
          <AlertCircle className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">Partial Backend Data Warning:</span>{' '}
            {loadWarnings.join(' | ')}
          </div>
        </div>
      )}

      <Tabs tabs={tabs} activeTab={activeTab} onChange={handleTabChange} />

      {/* TAB 1: TAMIL NADU HEAT MAP + LIVE CATEGORY INTELLIGENCE */}
      {activeTab === 'map' && (
        <div className="space-y-4">
          <TamilNaduHeatMap
            complaints={complaints}
            investigations={investigations}
            selectedDistrict={selectedDistrict}
            onSelectDistrict={setSelectedDistrict}
          />

          <Panel
            title="Cybercrime Category Intelligence"
            subtitle={`Statewide breakdown from live database (${complaints.length} recorded complaints)`}
            icon={ShieldAlert}
            noPadding
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                    <th className="py-3 px-4">Cybercrime Category</th>
                    <th className="py-3 px-3">Recorded Complaints</th>
                    <th className="py-3 px-3">Reported Loss (INR)</th>
                    <th className="py-3 px-3">Linked Cases / Trend</th>
                    <th className="py-3 px-4">Highest Priority / Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                  {categoryStats.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 px-4 text-center text-xs text-[#64748B]">
                        No complaint categories present in the database yet.
                      </td>
                    </tr>
                  ) : (
                    categoryStats.map((cat) => (
                      <tr key={cat.category} className="hover:bg-[#EAF3FF]/50">
                        <td className="py-2.5 px-4 font-semibold text-[#17365D]">
                          {cat.category}
                        </td>
                        <td className="py-2.5 px-3 font-mono font-semibold text-[#1765C5]">
                          {cat.cases.toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[#17365D]">
                          {formatInr(cat.totalLossInr)}
                        </td>
                        <td className="py-2.5 px-3 text-xs text-[#64748B]">
                          {cat.linkedInvestigations} linked case(s) &bull; Delta N/A
                        </td>
                        <td className="py-2.5 px-4">
                          <PillBadge
                            variant={
                              cat.riskLevel === 'Critical' || cat.riskLevel === 'High'
                                ? 'red'
                                : cat.riskLevel === 'Medium'
                                ? 'amber'
                                : 'green'
                            }
                          >
                            {cat.riskLevel}
                          </PillBadge>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 2: AI FINDINGS, CORRELATIONS, INDICATOR EXPLORER, NETWORK & THREAT FEED */}
      {activeTab === 'feed' && (
        <div className="space-y-4">
          {/* Risk Synthesis & Verification Posture Notice */}
          {riskSynthesis && (
            <div className="cp-panel p-4 bg-[#F8FBFF] border-[#B7D0EC] space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-bold text-[#17365D]">
                    Consolidated Dossier {classificationLatest?.report_code}:
                  </span>
                  <PillBadge
                    variant={
                      riskSynthesis?.highest_specialist_alert?.preliminary_risk_level === 'High' ||
                      riskSynthesis?.highest_specialist_alert?.preliminary_risk_level === 'Critical'
                        ? 'red'
                        : 'amber'
                    }
                  >
                    {riskSynthesis.overall_alert_posture ||
                      `Evidence Score: ${classificationLatest?.overall_risk_score}/100`}
                  </PillBadge>
                </div>
                <span className="text-[11px] text-[#64748B]">
                  {demoExcludedCount} Demo Record(s) Excluded from Operational Counts
                </span>
              </div>
              {riskSynthesis.alert_divergence_explanation && (
                <p className="text-xs text-[#475569] leading-relaxed">
                  {riskSynthesis.alert_divergence_explanation}
                </p>
              )}
              <div className="flex flex-wrap gap-2 text-[11px]">
                <PillBadge variant="green">
                  Confirmed: {classificationLatest?.tier_counts?.confirmed_observation ?? 0}
                </PillBadge>
                <PillBadge variant="blue">
                  Exact Match (Ext. Unverified):{' '}
                  {classificationLatest?.tier_counts?.exact_identifier_match ?? 0}
                </PillBadge>
                <PillBadge variant="amber">
                  Heuristic Signals: {classificationLatest?.tier_counts?.heuristic_signal ?? 0}
                </PillBadge>
                <PillBadge variant="slate">
                  Unverified / Demo / Empty:{' '}
                  {classificationLatest?.tier_counts?.unverified_or_demo_intelligence ?? 0}
                </PillBadge>
                <span className="text-[#64748B] self-center">
                  {riskSynthesis.external_verification_status}
                </span>
              </div>
            </div>
          )}

          {/* Section A: Deduplicated Intelligence Findings */}
          <Panel
            title="AI Intelligence Findings (Deduplicated Cross-Agent)"
            subtitle={`Showing ${deduplicatedFindings.length} finding item(s) across Classification (${classificationLatest?.report_code || 'N/A'}), Threat, Website & Payment agents`}
            icon={BrainCircuit}
          >
            {deduplicatedFindings.length === 0 ? (
              <div className="text-xs text-[#64748B] py-4 text-center">
                No agent intelligence findings recorded yet. Run the Chief Intelligence Orchestrator to generate a dossier.
              </div>
            ) : (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {deduplicatedFindings.map((fnd) => (
                  <div
                    key={fnd.id}
                    className={`cp-panel-compact p-4 flex flex-col justify-between gap-3 ${
                      fnd.badge.isDemo ? 'bg-[#F8FAFC] opacity-85' : 'bg-white'
                    }`}
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <PillBadge variant={fnd.badge.variant}>{fnd.badge.label}</PillBadge>
                        <span className="text-[10.5px] font-semibold text-[#1765C5]">
                          {fnd.id} &bull; {fnd.sourceAgent}
                        </span>
                      </div>
                      <h3 className="text-sm font-semibold text-[#17365D] mt-2.5">
                        {fnd.title}
                      </h3>
                      <p className="text-xs text-[#64748B] mt-1 leading-relaxed">
                        {fnd.description}
                      </p>
                      {fnd.verificationStatus && (
                        <div className="text-[11px] text-[#475569] mt-2">
                          <span className="font-semibold text-[#17365D]">Verification:</span>{' '}
                          {fnd.humanVerificationStatus || fnd.verificationStatus}
                          {fnd.latestReview && (
                            <span className="ml-1 text-[#1765C5]">
                              ({fnd.latestReview.reviewer_badge} &bull;{' '}
                              {String(fnd.latestReview.reviewed_at || '').slice(0, 16).replace('T', ' ')})
                            </span>
                          )}
                        </div>
                      )}
                      {fnd.sourceAgent === 'Payment Intelligence & Risk' &&
                        fnd.id.startsWith('PAYF-') &&
                        !fnd.badge.isDemo && (
                          <div className="flex flex-wrap items-center gap-1.5 mt-2">
                            {['accept', 'reject', 'requires_further_examination'].map((dec) => (
                              <button
                                key={dec}
                                type="button"
                                disabled={verifyingFindingId === fnd.id}
                                onClick={async () => {
                                  setVerifyingFindingId(fnd.id);
                                  setVerifyNotice('');
                                  try {
                                    const rev = await cyberPatrolApi.verifyPaymentFinding(
                                      fnd.id,
                                      {
                                        decision: dec,
                                        remarks: `Officer review (${dec}) recorded from Intelligence Center.`,
                                      },
                                      fnd.analysisCode
                                    );
                                    setVerifyNotice(
                                      `Recorded ${rev.verification_status} for ${rev.finding_code} (${rev.review_code}).`
                                    );
                                    await loadIntelligenceData();
                                  } catch (err) {
                                    setVerifyNotice(
                                      err?.message || 'Unable to record officer verification.'
                                    );
                                  } finally {
                                    setVerifyingFindingId('');
                                  }
                                }}
                                className="px-2 py-0.5 rounded border border-[#B7D0EC] bg-[#F8FBFF] text-[10.5px] font-semibold text-[#17365D] hover:bg-[#1765C5] hover:text-white cursor-pointer disabled:opacity-50"
                              >
                                {dec === 'accept'
                                  ? 'Confirm'
                                  : dec === 'reject'
                                  ? 'Reject'
                                  : 'Examine'}
                              </button>
                            ))}
                          </div>
                        )}
                    </div>

                    <div className="space-y-2 pt-2 border-t border-[#B7D0EC] text-xs">
                      <div className="flex flex-wrap gap-1.5">
                        {fnd.relatedCases.map((cid) => (
                          <button
                            key={cid}
                            type="button"
                            onClick={() => navigate(`/investigations?tab=detail&case=${cid}`)}
                            className="px-2 py-0.5 rounded bg-[#EAF3FF] text-[#1765C5] border border-[#3478D5]/50 font-mono text-[11px] hover:bg-[#1765C5] hover:text-white cursor-pointer"
                          >
                            {cid}
                          </button>
                        ))}
                        {fnd.relatedComplaints.map((cmp) => (
                          <span
                            key={cmp}
                            className="px-2 py-0.5 rounded bg-[#EDF5FD] text-[#17365D] border border-[#B7D0EC] font-mono text-[11px]"
                          >
                            {cmp}
                          </span>
                        ))}
                      </div>
                      {fnd.recommendedAction && (
                        <div className="text-[11.5px] text-[#17365D]">
                          <span className="text-[#1765C5] font-semibold">Next Action:</span>{' '}
                          {fnd.recommendedAction}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          {/* Section B: Cross-Complaint Correlations */}
          <Panel
            title="Cross-Complaint Correlations (Threat & Payment)"
            subtitle={`Latest runs: Threat ${threatCorrelations?.analysis_code || 'N/A'} & Payment ${paymentCorrelations?.analysis_code || 'N/A'} — masked identifiers excluded from matching`}
            icon={GitCompareArrows}
          >
            {correlationClusters.length === 0 ? (
              <div className="cp-panel-compact p-4 bg-[#F8FBFF] text-xs text-[#475569] leading-relaxed">
                <div className="font-semibold text-[#17365D] mb-1">
                  0 Cross-Complaint Identifier Correlations Detected
                </div>
                Only canonical, unmasked identifiers appearing across multiple complaints are linked. Current Threat ({threatLatest?.matchable_indicators_count ?? 0} matchable, {threatLatest?.masked_indicators_count ?? 0} masked excluded) and Payment ({paymentLatest?.matchable_identifiers_count ?? 0} matchable, {paymentLatest?.masked_identifiers_count ?? 0} masked excluded, {paymentLatest?.demo_identifiers_count ?? 0} demo excluded) analyses found no multi-complaint overlap.
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {correlationClusters.map((c) => (
                  <div key={c.id} className="cp-panel-compact p-3.5 bg-white space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-bold text-[#1765C5]">
                        {c.indicator}
                      </span>
                      <PillBadge variant={c.crossDistrict ? 'red' : 'blue'}>
                        {c.complaintCount} Complaints{c.crossDistrict ? ' • Cross-District' : ''}
                      </PillBadge>
                    </div>
                    <p className="text-xs text-[#64748B]">{c.summary}</p>
                    <div className="text-[11px] text-[#17365D] flex flex-wrap gap-2">
                      <span>Method: {c.matchMethod}</span>
                      <span>&bull; {c.verificationStatus}</span>
                      {c.lossInr !== null && (
                        <span>&bull; Reported Loss: {formatInr(c.lossInr)}</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          {/* Section B2: Payment Intelligence & Risk Dossier */}
          <Panel
            title="Payment Intelligence & Risk Dossier (Agent 5)"
            subtitle={`Analysis ${paymentLatest?.analysis_code || 'Not Run'} — Configurable deterministic risk, website payment profiles & evidence provenance (external Bank/NPCI APIs disconnected)`}
            icon={ShieldAlert}
          >
            {verifyNotice && (
              <div className="mb-3 p-2.5 rounded border border-[#B7D0EC] bg-[#EAF3FF] text-xs text-[#17365D]">
                {verifyNotice}
              </div>
            )}
            {!paymentLatest ? (
              <div className="text-xs text-[#64748B]">
                No Payment Intelligence run persisted yet. Execute the Chief Intelligence Orchestrator or Payment Intelligence agent.
              </div>
            ) : (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                  <div className="cp-panel-compact p-3 bg-[#F8FBFF]">
                    <div className="text-[#64748B]">Payment Risk Score</div>
                    <div className="font-bold text-sm text-[#17365D] mt-1">
                      {paymentLatest.risk_assessment?.insufficient_evidence
                        ? 'Insufficient Evidence'
                        : `${paymentLatest.risk_assessment?.preliminary_risk_level || 'Low'} (${paymentLatest.risk_assessment?.risk_score ?? 0}%)`}
                    </div>
                  </div>
                  <div className="cp-panel-compact p-3 bg-[#F8FBFF]">
                    <div className="text-[#64748B]">Matchable / Masked / Demo</div>
                    <div className="font-semibold text-[#17365D] mt-1">
                      {paymentLatest.matchable_identifiers_count} / {paymentLatest.masked_identifiers_count} / {paymentLatest.demo_identifiers_count}
                    </div>
                  </div>
                  <div className="cp-panel-compact p-3 bg-[#F8FBFF]">
                    <div className="text-[#64748B]">Linked Reported Loss</div>
                    <div className="font-semibold text-[#1765C5] mt-1">
                      {formatInr(paymentLatest.total_linked_loss_inr)}
                    </div>
                  </div>
                  <div className="cp-panel-compact p-3 bg-[#F8FBFF]">
                    <div className="text-[#64748B]">External Bank / NPCI KYC</div>
                    <div className="font-semibold text-[#B45309] mt-1">
                      Unavailable (Offline Mode)
                    </div>
                  </div>
                </div>

                {((paymentLatest.risk_assessment?.observed_factors || []).length > 0 ||
                  (paymentLatest.risk_assessment?.heuristic_factors || []).length > 0) && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="cp-panel-compact p-3 bg-white space-y-1">
                      <div className="font-semibold text-[#17365D]">Observed Evidence Risk Factors</div>
                      {(paymentLatest.risk_assessment?.observed_factors || []).length === 0 ? (
                        <div className="text-[#64748B]">None recorded.</div>
                      ) : (
                        paymentLatest.risk_assessment.observed_factors.map((f, idx) => (
                          <div key={idx} className="text-[11px] text-[#475569]">
                            • <strong>{f.factor}</strong> (+{f.points}): {f.detail}
                          </div>
                        ))
                      )}
                    </div>
                    <div className="cp-panel-compact p-3 bg-white space-y-1">
                      <div className="font-semibold text-[#17365D]">Heuristic / Website Red-Flag Signals</div>
                      {(paymentLatest.risk_assessment?.heuristic_factors || []).length === 0 ? (
                        <div className="text-[#64748B]">None recorded.</div>
                      ) : (
                        paymentLatest.risk_assessment.heuristic_factors.map((f, idx) => (
                          <div key={idx} className="text-[11px] text-[#475569]">
                            • <strong>{f.factor}</strong> (+{f.points}): {f.detail}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {(paymentLatest.website_payment_profiles || []).length > 0 && (
                  <div className="space-y-2">
                    <div className="font-semibold text-[#17365D]">
                      Extracted Website Payment Mechanisms ({paymentLatest.website_payment_profiles.length})
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {paymentLatest.website_payment_profiles.map((prof) => (
                        <div key={prof.inspection_code} className="cp-panel-compact p-3 bg-white space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-[#1765C5]">
                              {prof.defanged_domain}
                            </span>
                            <PillBadge variant={prof.suspicious_payment_indicator ? 'red' : 'slate'}>
                              {prof.inspection_code}
                            </PillBadge>
                          </div>
                          <div className="text-[11px] text-[#17365D]">
                            Modes: {(prof.payment_modes || []).join(', ') || 'None'}
                          </div>
                          <div className="text-[11px] text-[#64748B]">
                            Gateway: {prof.payment_gateway} &bull; Beneficiary: {prof.beneficiary_information} &bull; Anonymous: {prof.anonymous_payment_indicator ? 'Yes' : 'No'}
                          </div>
                          {prof.screenshot_evidence_code && (
                            <div className="text-[10.5px] font-mono text-[#1765C5]">
                              Screenshot Ref: {prof.screenshot_evidence_code}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {(paymentLatest.evidence_records || []).length > 0 && (
                  <div className="cp-panel-compact p-3 bg-white">
                    <div className="font-semibold text-[#17365D] mb-1.5">
                      Traceable Payment Evidence Provenance ({paymentLatest.evidence_records.length})
                    </div>
                    <div className="space-y-1 max-h-40 overflow-y-auto">
                      {paymentLatest.evidence_records.slice(0, 12).map((ev) => (
                        <div key={ev.evidence_code} className="text-[11px] text-[#475569] flex flex-wrap gap-2">
                          <span className="font-mono font-semibold text-[#1765C5]">{ev.evidence_code}</span>
                          <span>{ev.identifier_type}: <strong className="font-mono">{ev.masked_identifier}</strong></span>
                          <span>[{ev.evidence_tier} / {ev.source_type}]</span>
                          {ev.screenshot_evidence_code && <span>Shot: {ev.screenshot_evidence_code}</span>}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </Panel>

          {/* Section C: Indicator Explorer */}
          <Panel
            title="Indicator Explorer (Normalized & Registry IOCs)"
            subtitle={`Threat Normalization: ${threatLatest?.total_indicators_normalized ?? 0} processed (${threatLatest?.matchable_indicators_count ?? 0} matchable, ${threatLatest?.masked_indicators_count ?? 0} masked, ${threatLatest?.demo_indicators_count ?? 0} demo) | Payment: ${paymentLatest?.total_identifiers_normalized ?? 0} processed`}
            icon={Database}
            headerRight={
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={indicatorSearch}
                    onChange={(e) => setIndicatorSearch(e.target.value)}
                    placeholder="Search indicators..."
                    className="cp-input h-8 pl-8 pr-2.5 text-xs w-44"
                  />
                </div>
                <select
                  aria-label="Filter indicator type"
                  value={indicatorTypeFilter}
                  onChange={(e) => setIndicatorTypeFilter(e.target.value)}
                  className="cp-input h-8 px-2.5 text-xs cursor-pointer"
                >
                  <option value="All">All Types</option>
                  {indicatorTypeOptions.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
                <label className="inline-flex items-center gap-1.5 text-[11px] text-white cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeDemoIndicators}
                    onChange={(e) => setIncludeDemoIndicators(e.target.checked)}
                    className="cursor-pointer"
                  />
                  Show Demo Seed Rows
                </label>
              </div>
            }
            noPadding
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                    <th className="py-3 px-4">Code</th>
                    <th className="py-3 px-3">Type</th>
                    <th className="py-3 px-3">Indicator Value</th>
                    <th className="py-3 px-3">Origin / Provenance</th>
                    <th className="py-3 px-3">Status & Verification</th>
                    <th className="py-3 px-4">Observed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                  {explorerIndicators.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-6 px-4 text-center text-xs text-[#64748B]">
                        No indicators match the selected filters.
                      </td>
                    </tr>
                  ) : (
                    explorerIndicators.map((ind) => (
                      <tr
                        key={ind.code}
                        className={`hover:bg-[#EAF3FF]/50 ${ind.isDemo ? 'bg-[#F8FAFC]' : ''}`}
                      >
                        <td className="py-2.5 px-4 font-mono text-xs font-semibold text-[#17365D]">
                          {ind.code}
                        </td>
                        <td className="py-2.5 px-3 text-xs font-medium text-[#17365D]">
                          {ind.type}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-xs text-[#1765C5]">
                          {ind.value}
                        </td>
                        <td className="py-2.5 px-3 text-xs text-[#64748B]">
                          {ind.relationshipNote}
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="flex flex-wrap gap-1.5 items-center">
                            <PillBadge variant={ind.isDemo ? 'slate' : 'amber'}>
                              {ind.isDemo ? 'Demo Seed Record' : ind.status}
                            </PillBadge>
                            <span className="text-[11px] text-[#64748B]">
                              {ind.confidenceLabel}
                            </span>
                          </div>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-xs text-[#64748B] whitespace-nowrap">
                          {formatIsoDateTime(ind.createdAt)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Panel>

          {/* Section D: Live Correlation Network Graph */}
          <CorrelationNetworkGraph />

          {/* Section E: Threat Intelligence Feed */}
          <Panel
            title="Threat Intelligence Feed"
            subtitle="Database threat records (external NCRP / CERT-In / WHOIS live feeds currently disconnected)"
            icon={Radar}
            headerRight={
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={feedSearch}
                    onChange={(e) => setFeedSearch(e.target.value)}
                    placeholder="Filter threat feed..."
                    className="cp-input h-8 pl-8 pr-2.5 text-xs w-44"
                  />
                </div>
                <select
                  aria-label="Filter threat severity"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="cp-input h-8 px-2.5 text-xs cursor-pointer"
                >
                  <option value="All">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
              </div>
            }
            noPadding
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                    <th className="py-3 px-4">Severity / Record Type</th>
                    <th className="py-3 px-3">Threat Category</th>
                    <th className="py-3 px-3">Indicator</th>
                    <th className="py-3 px-3">Intelligence Summary</th>
                    <th className="py-3 px-3">Source Feed</th>
                    <th className="py-3 px-4">Observed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                  {filteredFeed.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-6 px-4 text-center text-xs text-[#64748B]">
                        No threat feed records match the current filters.
                      </td>
                    </tr>
                  ) : (
                    filteredFeed.map((item) => {
                      const demoRow = isDemoThreatRecord(item);
                      return (
                        <tr
                          key={item.record_code}
                          className={`hover:bg-[#EAF3FF]/50 ${demoRow ? 'bg-[#F8FAFC]' : ''}`}
                        >
                          <td className="py-3 px-4 whitespace-nowrap">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <PillBadge
                                variant={
                                  demoRow
                                    ? 'slate'
                                    : item.severity === 'Critical' || item.severity === 'High'
                                    ? 'red'
                                    : item.severity === 'Medium'
                                    ? 'amber'
                                    : 'green'
                                }
                              >
                                {item.severity}
                              </PillBadge>
                              {demoRow && <DemoBadge label="SEEDED SAMPLE" />}
                            </div>
                          </td>
                          <td className="py-3 px-3 font-semibold text-[#17365D] whitespace-nowrap">
                            {item.threat_category}
                          </td>
                          <td className="py-3 px-3 font-mono text-xs text-[#1765C5]">
                            {item.indicator}
                          </td>
                          <td className="py-3 px-3 text-xs text-[#64748B]">
                            {item.summary} ({item.blacklist_hits})
                          </td>
                          <td className="py-3 px-3 text-xs text-[#64748B] whitespace-nowrap">
                            {item.source_feed}
                          </td>
                          <td className="py-3 px-4 font-mono text-xs text-[#64748B] whitespace-nowrap">
                            {formatIsoDateTime(item.observed_at)}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 3: SIX-AGENT ARCHITECTURE & MONITOR */}
      {activeTab === 'agents' && <AgentMonitorPanel />}
    </div>
  );
}
