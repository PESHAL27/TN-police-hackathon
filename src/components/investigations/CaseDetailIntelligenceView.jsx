import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Clock,
  Cpu,
  FileSearch,
  FileText,
  Globe,
  Link2,
  PlayCircle,
  RefreshCw,
  ShieldAlert,
  Wallet,
} from 'lucide-react';
import { Panel } from '../ui/Panel';
import { Modal } from '../ui/Modal';
import { PillBadge, RiskDotStatus } from '../ui/StatusBadge';
import { cyberPatrolApi } from '../../services/apiClient';

function formatDt(val) {
  if (!val) return '—';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  return d.toLocaleString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function tierBadgeVariant(tier) {
  if (tier === 'confirmed_observation') return 'green';
  if (tier === 'exact_identifier_match') return 'blue';
  if (tier === 'heuristic_signal') return 'amber';
  return 'slate';
}

function tierReadableLabel(tier) {
  if (tier === 'confirmed_observation') return 'Confirmed Observation';
  if (tier === 'exact_identifier_match') return 'Exact Match (Unverified Ext.)';
  if (tier === 'heuristic_signal') return 'Heuristic Signal';
  return 'Unverified / Artifact / Demo';
}

export function CaseDetailIntelligenceView({
  cases = [],
  selectedCaseCode,
  onSelectCaseCode,
  orchestratorRuns = [],
  reports = [],
  onRefreshWorkspace,
}) {
  const effectiveCaseCode = selectedCaseCode || cases[0]?.case_code || '';

  const [reloadNonce, setReloadNonce] = useState(0);
  const [loading, setLoading] = useState(false);
  const [caseError, setCaseError] = useState('');
  const [caseDetail, setCaseDetail] = useState(null);

  const [ciResult, setCiResult] = useState(null);
  const [tiResult, setTiResult] = useState(null);
  const [wiResult, setWiResult] = useState(null);
  const [piResult, setPiResult] = useState(null);
  const [crResult, setCrResult] = useState(null);
  const [specialistErrors, setSpecialistErrors] = useState({});

  const [isRunningOrch, setIsRunningOrch] = useState(false);
  const [orchActionMsg, setOrchActionMsg] = useState('');
  const [orchActionError, setOrchActionError] = useState('');

  const [activeReportModal, setActiveReportModal] = useState(null);
  const [activeRunModal, setActiveRunModal] = useState(null);

  const triggerLocalRefresh = useCallback(() => {
    setReloadNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    if (!effectiveCaseCode) {
      setCaseDetail(null);
      return;
    }

    let active = true;
    setLoading(true);
    setCaseError('');
    setCiResult(null);
    setTiResult(null);
    setWiResult(null);
    setPiResult(null);
    setCrResult(null);
    setSpecialistErrors({});

    cyberPatrolApi
      .getInvestigation(effectiveCaseCode)
      .then(async (detail) => {
        if (!active) return;
        setCaseDetail(detail);

        const primaryComp = detail?.complaints?.[0]?.complaint_code || null;
        const caseComplaints = new Set((detail?.complaints || []).map((c) => c.complaint_code));

        const [ciRes, wiRes, piRes, tiRes, crRes] = await Promise.allSettled([
          primaryComp
            ? cyberPatrolApi.getComplaintIntelligenceResult(primaryComp)
            : Promise.resolve(null),
          primaryComp
            ? cyberPatrolApi.getWebsiteResultsForComplaint(primaryComp)
            : Promise.resolve(null),
          primaryComp
            ? cyberPatrolApi.getPaymentResultsForComplaint(primaryComp)
            : Promise.resolve(null),
          cyberPatrolApi.listThreatResults('?limit=5'),
          cyberPatrolApi.getClassificationResultForTarget(effectiveCaseCode),
        ]);

        if (!active) return;
        const errors = {};

        if (ciRes.status === 'fulfilled') setCiResult(ciRes.value);
        else if (ciRes.reason?.status && ciRes.reason.status !== 404) {
          errors.ci = ciRes.reason.message;
        }

        if (wiRes.status === 'fulfilled') setWiResult(wiRes.value);
        else if (wiRes.reason?.status && wiRes.reason.status !== 404) {
          errors.wi = wiRes.reason.message;
        }

        if (piRes.status === 'fulfilled') setPiResult(piRes.value);
        else if (piRes.reason?.status && piRes.reason.status !== 404) {
          errors.pi = piRes.reason.message;
        }

        if (tiRes.status === 'fulfilled') {
          const items = tiRes.value?.items || [];
          const matchedTi =
            items.find((run) => {
              const inNorm = (run.normalized_indicators || []).some(
                (n) => n.case_code === effectiveCaseCode || caseComplaints.has(n.complaint_code)
              );
              const inFindings = (run.findings || []).some(
                (f) =>
                  (f.related_cases || []).includes(effectiveCaseCode) ||
                  (f.related_complaints || []).some((cc) => caseComplaints.has(cc))
              );
              return inNorm || inFindings;
            }) || null;
          setTiResult(matchedTi);
        } else {
          errors.ti = tiRes.reason?.message;
        }

        if (crRes.status === 'fulfilled') setCrResult(crRes.value);
        else if (crRes.reason?.status && crRes.reason.status !== 404) {
          errors.cr = crRes.reason.message;
        }

        setSpecialistErrors(errors);
      })
      .catch((err) => {
        if (!active) return;
        setCaseError(err?.message || `Failed to load case dossier '${effectiveCaseCode}'.`);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [effectiveCaseCode, reloadNonce]);

  const handleTriggerOrchestrator = async () => {
    if (!caseDetail) return;
    setIsRunningOrch(true);
    setOrchActionError('');
    setOrchActionMsg('');
    const compCodes = (caseDetail.complaints || []).map((c) => c.complaint_code);
    try {
      const payload = {
        case_ids: [caseDetail.case_code],
        ...(compCodes.length > 0 ? { complaint_ids: compCodes } : {}),
        execution_strategy: 'sequential',
        include_report: true,
        force_reanalyze: true,
      };
      const run = await cyberPatrolApi.runOrchestrator(payload);
      setOrchActionMsg(
        `Orchestration ${run.run_code} completed (${run.lifecycle_status})${run.final_report_code ? ` — Report ${run.final_report_code}` : ''}.`
      );
      triggerLocalRefresh();
      if (onRefreshWorkspace) await onRefreshWorkspace();
    } catch (err) {
      setOrchActionError(err?.message || 'Failed to execute Chief Intelligence Orchestrator.');
    } finally {
      setIsRunningOrch(false);
    }
  };

  const handleOpenClassificationReport = async (reportCode) => {
    try {
      const full = await cyberPatrolApi.getClassificationReportByCode(reportCode);
      setActiveReportModal({
        report_code: full.report_code,
        title: full.structured_report?.header?.title || `Dossier ${full.report_code}`,
        status: 'Requires Officer Verification',
        content: full.markdown_content || JSON.stringify(full.structured_report, null, 2),
        meta: full,
      });
    } catch {
      const fallback = reports.find((r) => r.report_code === reportCode);
      if (fallback) {
        setActiveReportModal({
          report_code: fallback.report_code,
          title: fallback.title,
          status: fallback.status,
          content: fallback.summary_content,
          meta: null,
        });
      }
    }
  };

  const totalLoss = useMemo(() => {
    const comps = caseDetail?.complaints || [];
    return comps.reduce((sum, c) => sum + Number(c.loss_amount_inr || 0), 0);
  }, [caseDetail]);

  const matchingRuns = useMemo(() => {
    if (!caseDetail) return [];
    const compSet = new Set((caseDetail.complaints || []).map((c) => c.complaint_code));
    return orchestratorRuns.filter(
      (r) =>
        (r.case_codes || []).includes(caseDetail.case_code) ||
        (r.complaint_codes || []).some((cc) => compSet.has(cc))
    );
  }, [caseDetail, orchestratorRuns]);

  const matchingReports = useMemo(() => {
    if (!caseDetail) return [];
    return reports.filter((r) => r.case_id === caseDetail.id);
  }, [caseDetail, reports]);

  const timelineEvents = useMemo(() => {
    if (crResult?.timeline && crResult.timeline.length > 0) {
      return crResult.timeline;
    }
    if (!caseDetail) return [];
    const ev = [];
    if (caseDetail.created_at) {
      ev.push({
        timestamp: caseDetail.created_at,
        timestamp_source: 'investigation_cases.created_at',
        timeline_category: 'case_evidence',
        event_type: 'Investigation Case Opened',
        source: caseDetail.case_code,
        description: `Case ${caseDetail.case_code} opened for ${caseDetail.district}.`,
      });
    }
    for (const cmp of caseDetail.complaints || []) {
      ev.push({
        timestamp: cmp.created_at,
        timestamp_source: 'complaints.created_at',
        timeline_category: 'case_evidence',
        event_type: 'Complaint Recorded',
        source: cmp.complaint_code,
        description: `${cmp.complaint_code} (${cmp.category}) reported loss ₹${Number(cmp.loss_amount_inr || 0).toLocaleString('en-IN')}.`,
      });
    }
    ev.sort((a, b) => String(a.timestamp || '').localeCompare(String(b.timestamp || '')));
    return ev;
  }, [caseDetail, crResult]);

  if (cases.length === 0) {
    return (
      <div className="cp-panel p-6 text-center text-xs text-[#64748B]">
        No investigation cases available in backend database.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Case Selector & Action Strip */}
      <div className="cp-panel p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 flex-1 min-w-[240px]">
          <FileSearch className="w-4 h-4 text-[#1765C5] shrink-0" />
          <span className="text-xs font-semibold text-[#17365D] whitespace-nowrap">
            Select Case Dossier:
          </span>
          <select
            aria-label="Select investigation case"
            value={effectiveCaseCode}
            onChange={(e) => onSelectCaseCode(e.target.value)}
            className="cp-input h-9 px-3 flex-1 max-w-md cursor-pointer"
          >
            {cases.map((c) => (
              <option key={c.case_code} value={c.case_code}>
                {c.case_code} — {c.category} ({c.district}) • Risk {c.risk_score}%
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={triggerLocalRefresh}
            className="cp-btn-outline text-xs py-1.5 px-3"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh Data
          </button>
          <button
            type="button"
            disabled={isRunningOrch || loading || !caseDetail}
            onClick={handleTriggerOrchestrator}
            className="cp-btn-primary text-xs py-1.5 px-3 disabled:opacity-60"
          >
            <PlayCircle className="w-3.5 h-3.5" />
            {isRunningOrch ? 'Running Orchestrator...' : 'Run Chief Orchestrator'}
          </button>
        </div>
      </div>

      {orchActionError && (
        <div className="rounded-lg border border-[#DC3545]/40 bg-[#FEF2F2] px-4 py-2.5 text-xs text-[#991B1B]">
          {orchActionError}
        </div>
      )}
      {orchActionMsg && (
        <div className="rounded-lg border border-[#198754]/40 bg-[#ECFDF5] px-4 py-2.5 text-xs text-[#065F46]">
          {orchActionMsg}
        </div>
      )}

      {loading ? (
        <div className="cp-panel p-8 text-center text-xs text-[#64748B]">
          Loading complete case dossier &amp; specialist findings for {effectiveCaseCode}...
        </div>
      ) : caseError ? (
        <div className="cp-panel p-6 text-center text-xs text-[#991B1B]">
          <p>{caseError}</p>
          <button type="button" onClick={triggerLocalRefresh} className="mt-2 cp-btn-outline text-xs">
            Retry
          </button>
        </div>
      ) : !caseDetail ? null : (
        <Panel
          title={`Case Dossier: ${caseDetail.case_code}`}
          subtitle={`${caseDetail.ncrp_ref} • ${caseDetail.district} District • Updated ${formatDt(caseDetail.updated_at || caseDetail.created_at)}`}
          icon={ShieldAlert}
          headerRight={
            <div className="flex items-center gap-2">
              <span className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-white border border-[#B7D0EC]">
                <RiskDotStatus level={caseDetail.risk_level} />
              </span>
              <PillBadge variant="blue">{caseDetail.case_status}</PillBadge>
            </div>
          }
        >
          {/* 4 Top Summary Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 mb-4 text-xs">
            <div className="cp-panel-compact p-3">
              <div className="text-[#64748B]">Case Category</div>
              <div className="text-sm font-semibold text-[#17365D] mt-0.5">
                {caseDetail.category}
              </div>
            </div>
            <div className="cp-panel-compact p-3">
              <div className="text-[#64748B]">Case Risk Score</div>
              <div className="text-sm font-bold text-[#DC3545] mt-0.5">
                {caseDetail.risk_score}% ({caseDetail.risk_level} Risk)
              </div>
            </div>
            <div className="cp-panel-compact p-3">
              <div className="text-[#64748B]">Total Reported Loss (Complaints)</div>
              <div className="text-sm font-bold text-[#17365D] mt-0.5">
                ₹{totalLoss.toLocaleString('en-IN')}
              </div>
            </div>
            <div className="cp-panel-compact p-3">
              <div className="text-[#64748B]">Created / Updated</div>
              <div className="text-[11.5px] font-mono text-[#1765C5] mt-0.5">
                {formatDt(caseDetail.created_at)}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
            {/* Left Column: Complaints, Indicators & All 5 Specialist Outputs */}
            <div className="lg:col-span-7 space-y-3">
              <div className="cp-panel-compact p-3.5">
                <div className="font-semibold text-[#17365D] mb-1">Investigation Summary</div>
                <div className="text-[#1765C5] font-semibold mb-1">{caseDetail.title}</div>
                <p className="text-[#17365D] leading-relaxed">{caseDetail.summary}</p>
                <div className="mt-2 flex flex-wrap gap-2 text-[11px] text-[#64748B]">
                  <span>Websites Stored: {caseDetail.extra?.websites_count ?? 0}</span>
                  <span>• Payment Rows: {caseDetail.extra?.payment_identifiers_count ?? 0}</span>
                  <span>• Evidence Artifacts: {caseDetail.extra?.evidence_count ?? 0}</span>
                </div>
              </div>

              {/* Linked Complaint Details */}
              <div className="cp-panel-compact p-3.5">
                <div className="font-semibold text-[#17365D] mb-2">
                  Linked Complaints ({caseDetail.complaints?.length || 0})
                </div>
                {(caseDetail.complaints || []).length === 0 ? (
                  <p className="text-[#64748B]">No complaints currently linked to this case.</p>
                ) : (
                  <div className="space-y-2.5">
                    {caseDetail.complaints.map((cmp) => (
                      <div key={cmp.complaint_code} className="rounded-lg border border-[#B7D0EC] bg-white p-3 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono font-bold text-[#1765C5]">
                            {cmp.complaint_code} (NCRP: {cmp.ncrp_ack_no})
                          </span>
                          <div className="flex items-center gap-1.5">
                            <PillBadge variant="blue">{cmp.priority} Priority</PillBadge>
                            <PillBadge variant="slate">{cmp.triage_status}</PillBadge>
                          </div>
                        </div>
                        <div className="text-[#64748B] flex flex-wrap gap-x-3 gap-y-1">
                          <span>District: <strong className="text-[#17365D]">{cmp.district}</strong></span>
                          <span>Category: <strong className="text-[#17365D]">{cmp.category}</strong></span>
                          <span>Channel: {cmp.channel}</span>
                          <span>Loss: <strong className="text-[#17365D]">₹{Number(cmp.loss_amount_inr || 0).toLocaleString('en-IN')}</strong></span>
                        </div>
                        <div className="text-[#64748B] font-mono text-[11px] flex flex-wrap gap-x-3 gap-y-1">
                          <span>Victim Ref: {cmp.victim_reference}</span>
                          {cmp.masked_contact && <span>Contact: {cmp.masked_contact}</span>}
                          {cmp.suspect_domain && <span>Domain: {cmp.suspect_domain}</span>}
                          {cmp.suspect_upi && <span>UPI: {cmp.suspect_upi}</span>}
                        </div>
                        <p className="text-[#17365D] leading-relaxed">{cmp.summary}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Extracted Indicators with Provenance */}
              <div className="cp-panel-compact p-3.5">
                <div className="font-semibold text-[#17365D] mb-2 flex items-center gap-1.5">
                  <Link2 className="w-3.5 h-3.5 text-[#1765C5]" />
                  Extracted Indicators &amp; Provenance ({caseDetail.indicators?.length || 0})
                </div>
                {(caseDetail.indicators || []).length === 0 ? (
                  <p className="text-[#64748B]">No extracted indicators recorded for this case.</p>
                ) : (
                  <div className="space-y-1.5">
                    {caseDetail.indicators.map((ind) => (
                      <div
                        key={ind.indicator_code}
                        className="px-3 py-2 rounded-lg bg-white border border-[#3478D5]/50 flex flex-wrap items-center justify-between gap-2"
                      >
                        <div>
                          <span className="text-[10px] font-semibold uppercase text-[#1765C5] mr-2">
                            {ind.indicator_type}
                          </span>
                          <span className="font-mono font-semibold text-[#17365D]">
                            {ind.indicator_value}
                          </span>
                          <div className="text-[11px] text-[#64748B] mt-0.5">
                            {ind.relationship_note} • {ind.confidence_label}
                          </div>
                        </div>
                        <PillBadge variant={ind.confidence_label === 'Demo Record' ? 'amber' : 'slate'}>
                          {ind.status}
                        </PillBadge>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Specialist 1: Complaint Intelligence */}
              <div className="cp-panel-compact p-3.5 bg-white border-[#3478D5]">
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="font-semibold text-[#1765C5]">1. Complaint Intelligence Agent</span>
                  {ciResult && (
                    <PillBadge variant="blue">
                      {ciResult.analysis_code} • {ciResult.risk_assessment?.risk_level} ({ciResult.risk_assessment?.risk_score}/100)
                    </PillBadge>
                  )}
                </div>
                {specialistErrors.ci ? (
                  <p className="text-[#DC3545]">{specialistErrors.ci}</p>
                ) : !ciResult ? (
                  <p className="text-[#64748B] italic">Analysis Not Yet Available</p>
                ) : (
                  <div className="space-y-1.5 text-[#17365D]">
                    <div className="text-[11.5px] text-[#64748B]">
                      Predicted: <strong className="text-[#17365D]">{ciResult.classification?.predicted_category}</strong> ({ciResult.classification?.rule_strength_label} · uncalibrated)
                    </div>
                    <p className="leading-relaxed">{ciResult.intelligence_summary}</p>
                  </div>
                )}
              </div>

              {/* Specialist 2: Threat Intelligence */}
              <div className="cp-panel-compact p-3.5 bg-white">
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="font-semibold text-[#1765C5]">2. Threat Intelligence Correlations</span>
                  {tiResult && (
                    <PillBadge variant="slate">
                      {tiResult.analysis_code} • {tiResult.correlation_count} Correlation(s)
                    </PillBadge>
                  )}
                </div>
                {specialistErrors.ti ? (
                  <p className="text-[#DC3545]">{specialistErrors.ti}</p>
                ) : !tiResult ? (
                  <p className="text-[#64748B] italic">Analysis Not Yet Available</p>
                ) : (
                  <div className="space-y-1.5">
                    <div className="text-[#17365D]">
                      Preliminary Risk: <strong>{tiResult.threat_risk_assessment?.preliminary_threat_risk_level}</strong> ({tiResult.threat_risk_assessment?.risk_score}/100) • Verification: {tiResult.threat_risk_assessment?.verification_status}
                    </div>
                    {(tiResult.correlations || []).length === 0 ? (
                      <p className="text-[#64748B]">No exact cross-complaint indicator overlaps detected for this scope.</p>
                    ) : (
                      tiResult.correlations.map((cor) => (
                        <div key={cor.correlation_id} className="rounded border border-[#B7D0EC] p-2 bg-[#F8FBFF]">
                          <div className="font-mono font-semibold text-[#17365D]">
                            {cor.indicator_type}: {cor.masked_indicator} ({cor.complaint_count} complaints)
                          </div>
                          <div className="text-[11px] text-[#64748B]">{cor.evidence_summary}</div>
                        </div>
                      ))
                    )}
                  </div>
                )}
              </div>

              {/* Specialist 3: Website Investigation */}
              <div className="cp-panel-compact p-3.5 bg-white">
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="font-semibold text-[#1765C5] flex items-center gap-1">
                    <Globe className="w-3.5 h-3.5" /> 3. Website Investigation
                  </span>
                  {wiResult && (
                    <PillBadge variant="amber">
                      {wiResult.analysis_code} • {wiResult.overall_risk_assessment?.preliminary_risk_level} ({wiResult.overall_risk_assessment?.risk_score}/100)
                    </PillBadge>
                  )}
                </div>
                {specialistErrors.wi ? (
                  <p className="text-[#DC3545]">{specialistErrors.wi}</p>
                ) : !wiResult ? (
                  <p className="text-[#64748B] italic">Analysis Not Yet Available</p>
                ) : (
                  <div className="space-y-1.5">
                    {(wiResult.investigated_domains || []).map((dom) => (
                      <div key={dom.domain_hash || dom.canonical_domain} className="rounded border border-[#B7D0EC] p-2 bg-[#F8FBFF]">
                        <div className="font-mono font-semibold text-[#17365D]">
                          {dom.defanged_domain} (Score: {dom.risk_assessment?.risk_score ?? 0}/100)
                        </div>
                        <div className="text-[11px] text-[#64748B]">
                          Category: {dom.classification?.website_type || 'Unclassified'} • Patterns:{' '}
                          {(dom.patterns || []).map((p) => p.pattern_name).join(', ') || 'None'}
                        </div>
                        <div className="text-[10.5px] text-[#64748B]">
                          Inspection: {dom.inspection_summary?.inspection_status || 'Passive baseline'}
                          {dom.inspection_summary?.screenshot_evidence_code
                            ? ` • Screenshot ${dom.inspection_summary.screenshot_evidence_code}`
                            : ''}
                          {dom.passive_intel?.rdap_status
                            ? ` • RDAP: ${dom.passive_intel.rdap_status}`
                            : ''}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Specialist 4: Payment Intelligence */}
              {(() => {
                const piRisk = piResult?.risk_assessment || piResult?.overall_risk_assessment;
                return (
                  <div className="cp-panel-compact p-3.5 bg-white">
                    <div className="flex items-center justify-between gap-2 mb-1.5">
                      <span className="font-semibold text-[#1765C5] flex items-center gap-1">
                        <Wallet className="w-3.5 h-3.5" /> 4. Payment Intelligence &amp; Risk
                      </span>
                      {piResult && (
                        <PillBadge variant={piRisk?.preliminary_risk_level === 'Critical' || piRisk?.preliminary_risk_level === 'High' ? 'red' : 'slate'}>
                          {piResult.analysis_code} •{' '}
                          {piRisk?.insufficient_evidence
                            ? 'Insufficient Evidence'
                            : `${piRisk?.preliminary_risk_level || 'Low'} (${piRisk?.risk_score ?? 0}%)`}
                        </PillBadge>
                      )}
                    </div>
                    {specialistErrors.pi ? (
                      <p className="text-[#DC3545]">{specialistErrors.pi}</p>
                    ) : !piResult ? (
                      <p className="text-[#64748B] italic">Analysis Not Yet Available</p>
                    ) : (
                      <div className="space-y-1.5">
                        <div className="text-[#17365D]">
                          Correlations: {piResult.correlation_count} • Matchable:{' '}
                          {piResult.matchable_identifiers_count ?? 0} • Masked:{' '}
                          {piResult.masked_identifiers_count ?? piResult.masked_only_count ?? 0} • Demo Excluded:{' '}
                          {piResult.demo_identifiers_count ?? piResult.demo_records_count ?? 0}
                        </div>
                        {(piResult.website_payment_profiles || []).map((prof) => (
                          <div key={prof.inspection_code} className="text-[11px] text-[#17365D] bg-[#F8FBFF] border border-[#B7D0EC] rounded p-1.5">
                            Website {prof.defanged_domain} ({prof.inspection_code}): Modes [{(prof.payment_modes || []).join(', ')}] • Gateway: {prof.payment_gateway}
                          </div>
                        ))}
                        {(piResult.findings || []).map((pf) => (
                          <div key={pf.finding_id} className="text-[11px] text-[#64748B]">
                            • <strong className="text-[#17365D]">{pf.title}</strong> ({pf.human_verification_status || pf.verification_status})
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* Specialist 5: Classification & Reporting Dossier */}
              <div className="cp-panel-compact p-3.5 bg-white border-[#3478D5]">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                  <span className="font-semibold text-[#1765C5] flex items-center gap-1">
                    <FileText className="w-3.5 h-3.5" /> 5. Classification &amp; Reporting Dossier
                  </span>
                  {crResult && (
                    <button
                      type="button"
                      onClick={() => handleOpenClassificationReport(crResult.report_code)}
                      className="px-2.5 py-1 rounded text-[11px] font-semibold bg-[#EAF3FF] text-[#1765C5] border border-[#3478D5] hover:bg-[#1765C5] hover:text-white cursor-pointer"
                    >
                      View Dossier ({crResult.report_code})
                    </button>
                  )}
                </div>
                {specialistErrors.cr ? (
                  <p className="text-[#DC3545]">{specialistErrors.cr}</p>
                ) : !crResult ? (
                  <p className="text-[#64748B] italic">Analysis Not Yet Available</p>
                ) : (
                  <div className="space-y-2">
                    {crResult.risk_synthesis?.overall_alert_posture && (
                      <div className="rounded bg-[#EAF3FF] border border-[#3478D5]/50 px-2.5 py-1.5 text-[#17365D] font-medium">
                        {crResult.risk_synthesis.overall_alert_posture}
                      </div>
                    )}
                    <div className="text-[11px] text-[#64748B]">
                      Classification: <strong className="text-[#17365D]">{crResult.overall_classification}</strong> • Contradictions: {crResult.contradictions_count} • Missing/Unresolved: {crResult.unresolved_gaps_count}
                    </div>
                    <div className="space-y-1.5">
                      {(crResult.consolidated_findings || []).map((item) => (
                        <div key={item.item_code} className="rounded border border-[#B7D0EC] p-2 bg-[#F8FBFF]">
                          <div className="flex flex-wrap items-center justify-between gap-1">
                            <span className="font-semibold text-[#17365D]">{item.title}</span>
                            <PillBadge variant={tierBadgeVariant(item.evidence_tier)}>
                              {tierReadableLabel(item.evidence_tier)}
                            </PillBadge>
                          </div>
                          <div className="text-[11px] text-[#64748B] mt-0.5">
                            Sources: {item.source_agent} ({item.source_finding_ids?.join(', ')}) • {item.verification_status}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Right Column: Timeline, Orchestrator Runs & Generated Reports */}
            <div className="lg:col-span-5 space-y-3">
              {/* Investigation & Processing Timeline */}
              <div className="cp-panel-compact p-3.5">
                <div className="font-semibold text-[#17365D] mb-2 flex items-center gap-1.5">
                  <Clock className="w-3.5 h-3.5 text-[#1765C5]" />
                  Investigation &amp; Processing Timeline ({timelineEvents.length})
                </div>
                {timelineEvents.length === 0 ? (
                  <p className="text-[#64748B]">No persisted timeline timestamps found.</p>
                ) : (
                  <ul className="space-y-2.5 border-l border-[#3478D5] pl-3 ml-1 max-h-80 overflow-y-auto pr-1">
                    {timelineEvents.map((step, i) => (
                      <li key={i} className="relative">
                        <span className="w-2 h-2 rounded-full bg-[#1765C5] absolute -left-[17px] top-1" />
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10.5px] font-semibold text-[#1765C5]">
                            {formatDt(step.timestamp)}
                          </span>
                          {step.timeline_category && (
                            <PillBadge variant={step.timeline_category === 'case_evidence' ? 'blue' : 'slate'}>
                              {step.timeline_category === 'case_evidence' ? 'Case/Evidence' : 'Processing'}
                            </PillBadge>
                          )}
                        </div>
                        <div className="font-semibold text-[#17365D] mt-0.5">{step.event_type}</div>
                        <div className="text-[#64748B] mt-0.5">{step.description}</div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Previous Orchestration Runs */}
              <div className="cp-panel-compact p-3.5">
                <div className="font-semibold text-[#17365D] mb-2 flex items-center gap-1.5">
                  <Cpu className="w-3.5 h-3.5 text-[#1765C5]" />
                  Orchestration Runs for Case ({matchingRuns.length})
                </div>
                {matchingRuns.length === 0 ? (
                  <p className="text-[#64748B]">
                    No Chief Intelligence Orchestrator runs recorded for this case yet. Use &quot;Run Chief Orchestrator&quot; above to run one.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {matchingRuns.map((run) => (
                      <div key={run.run_code} className="rounded-lg border border-[#B7D0EC] bg-white p-2.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-bold text-[#1765C5]">{run.run_code}</span>
                          <PillBadge
                            variant={
                              run.lifecycle_status === 'completed'
                                ? 'green'
                                : run.lifecycle_status === 'partially_completed'
                                ? 'amber'
                                : 'red'
                            }
                          >
                            {run.lifecycle_status}
                          </PillBadge>
                        </div>
                        <div className="text-[11px] text-[#64748B] mt-1">
                          Strategy: {run.effective_strategy} • Steps: {run.steps?.length || 0} • Report: {run.final_report_code || 'None'}
                        </div>
                        <div className="mt-1.5 flex items-center justify-between">
                          <span className="font-mono text-[10.5px] text-[#64748B]">
                            {formatDt(run.completed_at || run.started_at)}
                          </span>
                          <button
                            type="button"
                            onClick={() => setActiveRunModal(run)}
                            className="text-[11px] font-semibold text-[#1765C5] hover:underline cursor-pointer"
                          >
                            Inspect Trace
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Generated Investigation Reports */}
              <div className="cp-panel-compact p-3.5">
                <div className="font-semibold text-[#17365D] mb-2 flex items-center gap-1.5">
                  <FileText className="w-3.5 h-3.5 text-[#1765C5]" />
                  Generated Investigation Reports ({matchingReports.length})
                </div>
                {matchingReports.length === 0 ? (
                  <p className="text-[#64748B]">No generated reports persisted for this case yet.</p>
                ) : (
                  <div className="space-y-2">
                    {matchingReports.map((rep) => (
                      <div key={rep.report_code} className="rounded-lg border border-[#B7D0EC] bg-white p-2.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-bold text-[#1765C5]">{rep.report_code}</span>
                          <PillBadge variant={rep.status === 'Ready' ? 'green' : 'amber'}>
                            {rep.status}
                          </PillBadge>
                        </div>
                        <div className="font-medium text-[#17365D] mt-1">{rep.title}</div>
                        <div className="mt-1.5 flex items-center justify-between text-[11px] text-[#64748B]">
                          <span>{formatDt(rep.created_at)}</span>
                          <button
                            type="button"
                            onClick={() => {
                              if (rep.report_code.startsWith('RPT-C-')) {
                                handleOpenClassificationReport(rep.report_code);
                              } else {
                                setActiveReportModal({
                                  report_code: rep.report_code,
                                  title: rep.title,
                                  status: rep.status,
                                  content: rep.summary_content,
                                  meta: null,
                                });
                              }
                            }}
                            className="text-[#1765C5] font-semibold hover:underline cursor-pointer"
                          >
                            View Report
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {crResult?.gaps_and_contradictions?.counts && (
                <div className="cp-panel-compact p-3.5 bg-[#FFFBEB]/60 border-[#F59E0B]/40">
                  <div className="font-semibold text-[#B45309] mb-1 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5" /> Verification &amp; Evidence Gaps
                  </div>
                  <div className="text-[11px] text-[#17365D] space-y-0.5">
                    <div>Contradictions: {crResult.gaps_and_contradictions.counts.substantive_contradictions_count}</div>
                    <div>Category Normalization Notes: {crResult.gaps_and_contradictions.counts.category_normalization_differences_count}</div>
                    <div>Missing Evidence Items: {crResult.gaps_and_contradictions.counts.missing_evidence_items_count}</div>
                    <div>Unresolved Questions: {crResult.gaps_and_contradictions.counts.unresolved_questions_count}</div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </Panel>
      )}

      {/* Report Viewer Modal */}
      <Modal
        isOpen={Boolean(activeReportModal)}
        onClose={() => setActiveReportModal(null)}
        title={activeReportModal ? `${activeReportModal.report_code} — ${activeReportModal.title}` : ''}
        subtitle={activeReportModal ? `Status: ${activeReportModal.status} (Requires Officer Verification)` : ''}
      >
        {activeReportModal && (
          <div className="space-y-3 text-xs">
            <pre className="whitespace-pre-wrap font-mono text-[11.5px] bg-[#F8FBFF] border border-[#B7D0EC] rounded-lg p-3 max-h-[60vh] overflow-y-auto text-[#17365D]">
              {activeReportModal.content}
            </pre>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setActiveReportModal(null)}
                className="cp-btn-outline"
              >
                Close
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Orchestration Run Trace Modal */}
      <Modal
        isOpen={Boolean(activeRunModal)}
        onClose={() => setActiveRunModal(null)}
        title={activeRunModal ? `Orchestration Run ${activeRunModal.run_code}` : ''}
        subtitle={activeRunModal ? `${activeRunModal.lifecycle_status} • Strategy: ${activeRunModal.effective_strategy}` : ''}
      >
        {activeRunModal && (
          <div className="space-y-3 text-xs max-h-[65vh] overflow-y-auto">
            {activeRunModal.executive_summary?.overall_alert_posture && (
              <div className="cp-panel-compact p-2.5 bg-[#EAF3FF] text-[#17365D] font-medium">
                {activeRunModal.executive_summary.overall_alert_posture}
              </div>
            )}
            <div className="space-y-1.5">
              {(activeRunModal.steps || []).map((st) => (
                <div key={`${st.agent_id}-${st.step_order}`} className="cp-panel-compact p-2.5">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-[#17365D]">
                      {st.step_order}. {st.agent_name}
                    </span>
                    <PillBadge variant={st.status === 'completed' ? 'green' : st.status === 'failed' ? 'red' : 'slate'}>
                      {st.status}
                    </PillBadge>
                  </div>
                  <div className="text-[11px] text-[#64748B] mt-1">{st.selection_reason}</div>
                  {st.output_reference && (
                    <div className="text-[11px] font-mono text-[#1765C5] mt-0.5">
                      Output: {st.output_reference}
                    </div>
                  )}
                </div>
              ))}
            </div>
            <div className="flex justify-end">
              <button type="button" onClick={() => setActiveRunModal(null)} className="cp-btn-outline">
                Close
              </button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
