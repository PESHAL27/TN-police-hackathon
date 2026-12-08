import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileBadge,
  FileCheck2,
  FileCode2,
  FileSpreadsheet,
  FileText,
  RefreshCw,
  Scale,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { DemoBadge, Panel } from '../components/ui/Panel';
import { Tabs } from '../components/ui/Tabs';
import { PillBadge } from '../components/ui/StatusBadge';
import { Modal } from '../components/ui/Modal';
import { exportRowsToCsv, triggerFileDownload } from '../utils/formatters';
import { cyberPatrolApi } from '../services/apiClient';

function formatDt(val) {
  if (!val) return 'Not Available';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  return d.toISOString().replace('T', ' ').slice(0, 16);
}

function isSampleReportRecord(report) {
  const gen = String(report?.generated_by || '').toLowerCase();
  const sum = String(report?.summary_content || '').toLowerCase();
  const code = String(report?.report_code || '').toUpperCase();
  return (
    gen.includes('sample') ||
    gen.includes('template') ||
    sum.includes('sample dossier') ||
    code === 'RPT-2026-091'
  );
}

function getTierMeta(tier) {
  const t = String(tier || '').toLowerCase();
  if (t === 'confirmed_observation') return { label: 'Confirmed Observation', variant: 'green' };
  if (t === 'exact_identifier_match') return { label: 'Exact Match (Ext. Unverified)', variant: 'blue' };
  if (t === 'heuristic_signal') return { label: 'Heuristic Signal', variant: 'amber' };
  return { label: 'Unverified / Demo Intelligence', variant: 'slate' };
}

function getRiskBadgeVariant(level) {
  const l = String(level || '').toLowerCase();
  if (l === 'critical' || l === 'high') return 'red';
  if (l === 'medium') return 'amber';
  if (l === 'low') return 'green';
  return 'slate';
}

export function ReportsPage() {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState('reports');
  const [categoryFilter, setCategoryFilter] = useState('All');
  const [originFilter, setOriginFilter] = useState('All');
  const [query, setQuery] = useState('');
  const [exportToast, setExportToast] = useState('');

  // Live Backend Data
  const [loading, setLoading] = useState(true);
  const [loadWarnings, setLoadWarnings] = useState([]);
  const [rawReports, setRawReports] = useState([]);
  const [dossiers, setDossiers] = useState([]);
  const [investigations, setInvestigations] = useState([]);

  // Report Detail Modal State
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [activeDetail, setActiveDetail] = useState(null);

  // Draft Legal Notice Builder (backed by live cases)
  const [noticeType, setNoticeType] = useState('Section 79(3)(b) IT Act');
  const [noticeCaseCode, setNoticeCaseCode] = useState('');
  const [intermediaryName, setIntermediaryName] = useState(
    'Grievance Officer / Nodal Officer — Concerned Intermediary'
  );
  const [actionRequested, setActionRequested] = useState(
    'Preserve subscriber logs and evaluate disabling access upon authorised statutory verification'
  );
  const [complianceHours, setComplianceHours] = useState('24 Hours');

  const showToast = useCallback((msg) => {
    setExportToast(msg);
    setTimeout(() => setExportToast(''), 3500);
  }, []);

  const loadReportsData = useCallback(async () => {
    setLoading(true);
    setLoadWarnings([]);

    const [repRes, clsRes, invRes] = await Promise.allSettled([
      cyberPatrolApi.listReports(),
      cyberPatrolApi.listClassificationResults('?limit=100'),
      cyberPatrolApi.listInvestigations('?limit=200'),
    ]);

    const warnings = [];
    const reportsList =
      repRes.status === 'fulfilled' && Array.isArray(repRes.value) ? repRes.value : [];
    if (repRes.status === 'rejected') {
      warnings.push(`Reports API: ${repRes.reason?.message || 'request failed'}`);
    }

    const dossierItems =
      clsRes.status === 'fulfilled' && Array.isArray(clsRes.value?.items)
        ? clsRes.value.items
        : [];
    if (clsRes.status === 'rejected') {
      warnings.push(`Classification Dossiers API: ${clsRes.reason?.message || 'request failed'}`);
    }

    const invItems =
      invRes.status === 'fulfilled' && Array.isArray(invRes.value) ? invRes.value : [];
    if (invRes.status === 'rejected') {
      warnings.push(`Investigations API: ${invRes.reason?.message || 'request failed'}`);
    }

    setRawReports(reportsList);
    setDossiers(dossierItems);
    setInvestigations(invItems);
    if (invItems.length > 0) {
      setNoticeCaseCode((prev) =>
        prev && invItems.some((c) => c.case_code === prev) ? prev : invItems[0].case_code
      );
    }
    setLoadWarnings(warnings);
    setLoading(false);
  }, []);

  useEffect(() => {
    loadReportsData();
  }, [loadReportsData]);

  // Deduplicate & merge /reports with /agents/classification-reporting/results by report_code
  const unifiedReports = useMemo(() => {
    const invById = new Map();
    investigations.forEach((c) => invById.set(c.id, c));

    const dossierByCode = new Map();
    for (const d of dossiers) {
      if (d?.report_code) dossierByCode.set(String(d.report_code).toUpperCase(), d);
    }

    const mergedByCode = new Map();

    for (const r of rawReports) {
      const codeKey = String(r.report_code || '').toUpperCase();
      if (!codeKey) continue;
      const dossier = dossierByCode.get(codeKey) || null;
      const linkedCase = r.case_id ? invById.get(r.case_id) : null;
      const execCases = dossier?.structured_report?.executive_summary?.cases_in_scope || [];
      const execComplaints = dossier?.structured_report?.executive_summary?.complaint_codes || [];
      const isSample = isSampleReportRecord(r);

      mergedByCode.set(codeKey, {
        report_code: r.report_code,
        analysis_code: dossier?.analysis_code || null,
        title: r.title || `${r.report_category} (${r.report_code})`,
        report_category: r.report_category || dossier?.report_category || 'Investigation Dossier',
        district: r.district || 'Unspecified',
        case_code: linkedCase?.case_code || execCases[0] || (r.case_id ? `CASE#${r.case_id}` : 'Multi-Case / Scope'),
        cases_in_scope: execCases.length > 0 ? execCases : linkedCase ? [linkedCase.case_code] : [],
        complaint_codes: execComplaints,
        generated_by: r.generated_by,
        status: r.status,
        summary_content: r.summary_content,
        created_at: dossier?.created_at || r.created_at,
        isSample,
        hasDossier: Boolean(dossier),
        dossier,
        baseReport: r,
      });
    }

    for (const [codeKey, dossier] of dossierByCode.entries()) {
      if (mergedByCode.has(codeKey)) continue;
      const exec = dossier?.structured_report?.executive_summary || {};
      const cases = exec.cases_in_scope || [];
      const districts = exec.districts || [];
      mergedByCode.set(codeKey, {
        report_code: dossier.report_code,
        analysis_code: dossier.analysis_code,
        title:
          dossier?.structured_report?.header?.title ||
          `${dossier.report_category} — ${dossier.overall_classification} (${cases[0] || dossier.report_code})`,
        report_category: dossier.report_category || 'Investigation Dossier',
        district: districts.length > 1 ? `Multi-District (${districts.length})` : districts[0] || 'Statewide',
        case_code: cases[0] || 'Scope',
        cases_in_scope: cases,
        complaint_codes: exec.complaint_codes || [],
        generated_by: 'Classification & Reporting Agent',
        status: 'Requires Officer Verification',
        summary_content: dossier.markdown_content || '',
        created_at: dossier.created_at,
        isSample: false,
        hasDossier: true,
        dossier,
        baseReport: null,
      });
    }

    return Array.from(mergedByCode.values()).sort((a, b) =>
      String(b.created_at || '').localeCompare(String(a.created_at || ''))
    );
  }, [rawReports, dossiers, investigations]);

  const categoryOptions = useMemo(() => {
    const set = new Set();
    unifiedReports.forEach((r) => r.report_category && set.add(r.report_category));
    return ['All', ...Array.from(set).sort()];
  }, [unifiedReports]);

  const filteredReports = useMemo(() => {
    const q = query.trim().toLowerCase();
    return unifiedReports.filter((r) => {
      const matchesCat = categoryFilter === 'All' || r.report_category === categoryFilter;
      const matchesOrigin =
        originFilter === 'All' ||
        (originFilter === 'Operational' && !r.isSample) ||
        (originFilter === 'Sample' && r.isSample);
      const matchesQ =
        !q ||
        r.report_code.toLowerCase().includes(q) ||
        r.title.toLowerCase().includes(q) ||
        r.case_code.toLowerCase().includes(q) ||
        r.district.toLowerCase().includes(q) ||
        r.complaint_codes.some((c) => c.toLowerCase().includes(q));
      return matchesCat && matchesOrigin && matchesQ;
    });
  }, [unifiedReports, categoryFilter, originFilter, query]);

  // Evidence records extracted truthfully from dossiers (no invented hashes or fake EVD rows)
  const evidenceRecords = useMemo(() => {
    const seen = new Map();
    for (const d of dossiers) {
      const exec = d?.structured_report?.executive_summary || {};
      const caseCode = (exec.cases_in_scope || [])[0] || 'Unlinked';
      const timeline = d?.structured_report?.timelines?.investigation_evidence_timeline || d?.timeline || [];
      for (const ev of timeline) {
        if (String(ev.event_type || '').toLowerCase().includes('evidence artifact')) {
          const src = ev.source || 'Artifact';
          if (!seen.has(src)) {
            seen.set(src, {
              evidenceId: src,
              caseCode,
              description: ev.description,
              timestamp: ev.timestamp,
              status: 'Logged (Unverified)',
              gapDetail: '',
            });
          }
        }
      }
      const missing = d?.gaps_and_contradictions?.missing_evidence || [];
      for (const g of missing) {
        if (g.gap_type === 'empty_evidence_artifact' && g.evidence_code) {
          const existing = seen.get(g.evidence_code) || {
            evidenceId: g.evidence_code,
            caseCode,
            description: g.detail,
            timestamp: d.created_at,
          };
          existing.status = 'Empty Artifact — Re-upload Required';
          existing.gapDetail = g.detail;
          seen.set(g.evidence_code, existing);
        }
      }
    }
    return Array.from(seen.values());
  }, [dossiers]);

  const handleOpenReportDetail = async (row) => {
    setDetailError('');
    setDetailLoading(true);
    setActiveDetail({
      summaryRow: row,
      dossier: row.dossier || null,
      reportRecord: row.baseReport || null,
    });

    try {
      if (row.hasDossier) {
        const freshDossier = await cyberPatrolApi.getClassificationReportByCode(row.report_code);
        setActiveDetail((prev) => ({
          ...prev,
          dossier: freshDossier,
        }));
      } else {
        const freshReport = await cyberPatrolApi.getReport(row.report_code);
        setActiveDetail((prev) => ({
          ...prev,
          reportRecord: freshReport,
        }));
      }
    } catch (err) {
      setDetailError(err?.message || 'Unable to load full persisted report detail from backend.');
    } finally {
      setDetailLoading(false);
    }
  };

  const handleDownloadJson = (row, dossierOverride = null) => {
    const payload = dossierOverride || row.dossier || row.baseReport;
    if (!payload) return;
    triggerFileDownload(
      `${row.report_code}.json`,
      JSON.stringify(payload, null, 2),
      'application/json'
    );
    showToast(`Downloaded ${row.report_code}.json`);
  };

  const handleDownloadMarkdown = (row, dossierOverride = null) => {
    const d = dossierOverride || row.dossier;
    const md = d?.markdown_content || row.summary_content;
    if (!md) return;
    triggerFileDownload(`${row.report_code}.md`, md, 'text/markdown;charset=utf-8');
    showToast(`Downloaded ${row.report_code}.md`);
  };

  const handleDownloadRowCsv = (row) => {
    exportRowsToCsv(
      `${row.report_code}_summary.csv`,
      [
        { key: 'report_code', label: 'Report Code' },
        { key: 'analysis_code', label: 'Analysis Code' },
        { key: 'title', label: 'Title' },
        { key: 'report_category', label: 'Category' },
        { key: 'case_code', label: 'Primary Case' },
        { key: 'district', label: 'District' },
        { key: 'risk_display', label: 'Consolidated Risk Score' },
        { key: 'specialist_alert', label: 'Highest Specialist Alert' },
        { key: 'origin_label', label: 'Origin' },
        { key: 'status', label: 'Status' },
        { key: 'created_at', label: 'Created At' },
      ],
      [
        {
          ...row,
          analysis_code: row.analysis_code || 'N/A',
          risk_display: row.dossier
            ? `${row.dossier.overall_risk_score}/100 (${row.dossier.preliminary_risk_level})`
            : 'N/A',
          specialist_alert: row.dossier?.risk_synthesis?.overall_alert_posture || 'N/A',
          origin_label: row.isSample ? 'Sample / Template' : 'Persisted Operational',
          created_at: formatDt(row.created_at),
        },
      ]
    );
    showToast(`Exported ${row.report_code}_summary.csv`);
  };

  const handleExportAllCsv = () => {
    exportRowsToCsv(
      'cyber_patrol_reports_index.csv',
      [
        { key: 'report_code', label: 'Report Code' },
        { key: 'title', label: 'Title' },
        { key: 'report_category', label: 'Category' },
        { key: 'case_code', label: 'Case Scope' },
        { key: 'district', label: 'District' },
        { key: 'risk_score', label: 'Consolidated Evidence Score' },
        { key: 'origin_label', label: 'Origin' },
        { key: 'status', label: 'Status' },
        { key: 'created_at', label: 'Created At' },
      ],
      filteredReports.map((r) => ({
        ...r,
        risk_score: r.dossier ? `${r.dossier.overall_risk_score}/100 (${r.dossier.preliminary_risk_level})` : 'N/A',
        origin_label: r.isSample ? 'Sample / Template' : 'Operational',
        created_at: formatDt(r.created_at),
      }))
    );
    showToast('Exported filtered reports table to CSV');
  };

  // Live Case Selection for Draft Legal Notice
  const selectedCaseObj = useMemo(
    () => investigations.find((c) => c.case_code === noticeCaseCode) || investigations[0] || null,
    [investigations, noticeCaseCode]
  );

  const buildNoticeText = () => {
    if (!selectedCaseObj) {
      return 'No investigation cases loaded from backend database.';
    }
    return `*** DRAFT LEGAL NOTICE — REQUIRES AUTHORISED HUMAN VERIFICATION ***
GOVERNMENT OF TAMIL NADU — POLICE DEPARTMENT (CYBER CRIME WING)

STATUTORY PROVISION TEMPLATE: ${noticeType.toUpperCase()}

Notice Ref : TN-CCW/DRAFT/${selectedCaseObj.case_code}
Case ID    : ${selectedCaseObj.case_code} (NCRP Ref: ${selectedCaseObj.ncrp_ref})
District   : ${selectedCaseObj.district}
Category   : ${selectedCaseObj.category}

To,
${intermediaryName}

Subject: Draft Preservation / Evaluation Request (${selectedCaseObj.category})

1. Reference Case ${selectedCaseObj.case_code} (Status: ${selectedCaseObj.case_status}, Case Risk Score: ${selectedCaseObj.risk_score}/100 ${selectedCaseObj.risk_level}).
2. Requested Action Window (${complianceHours}):
   "${actionRequested}"

3. IMPORTANT: This document is a working draft generated from persisted case metadata. Exact identifiers, subscriber ownership, and legal statutory applicability must be independently verified and signed by an authorised Investigating Officer before any official issuance.`;
  };

  const tabs = [
    { id: 'reports', label: 'Reports Repository', icon: FileText, count: unifiedReports.length },
    { id: 'notice', label: 'Draft Legal Notices', icon: Scale },
    { id: 'evidence', label: 'Evidence Artifacts', icon: FileBadge, count: evidenceRecords.length },
  ];

  // Extract detail modal sections safely
  const detailDossier = activeDetail?.dossier || null;
  const detailRow = activeDetail?.summaryRow || null;
  const detailReport = activeDetail?.reportRecord || null;

  const deduplicatedDetailFindings = useMemo(() => {
    if (!detailDossier?.consolidated_findings) return [];
    const seen = new Set();
    return detailDossier.consolidated_findings.filter((f) => {
      const key = f.item_code || f.title;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }, [detailDossier]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-[22px] font-bold text-[#17365D] tracking-tight">
              Reports &amp; Legal Notices
            </h1>
            <PillBadge variant="blue">
              Persisted Records ({unifiedReports.length})
            </PillBadge>
          </div>
          <p className="text-[12.5px] text-[#64748B] mt-0.5">
            Database-backed investigation dossiers, evidence verification tiers, gap analysis &amp; JSON / Markdown / CSV exports
          </p>
        </div>

        <div className="flex items-center gap-2">
          {exportToast && (
            <PillBadge variant="green">
              <FileCheck2 className="w-3.5 h-3.5 mr-1" />
              {exportToast}
            </PillBadge>
          )}
          <button
            type="button"
            onClick={loadReportsData}
            disabled={loading}
            className="cp-btn-outline text-xs cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            {loading ? 'Refreshing...' : 'Refresh Reports'}
          </button>
        </div>
      </div>

      {loadWarnings.length > 0 && (
        <div className="cp-panel p-3 border-[#F59E0B] bg-[#FFFBEB] text-xs text-[#92400E] flex items-start gap-2">
          <AlertCircle className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">Backend Warning:</span> {loadWarnings.join(' | ')}
          </div>
        </div>
      )}

      <Tabs tabs={tabs} activeTab={activeTab} onChange={setActiveTab} />

      {/* TAB 1: REPORTS REPOSITORY */}
      {activeTab === 'reports' && (
        <div className="space-y-4">
          <div className="cp-panel p-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3 flex-1">
              <div className="relative flex-1 min-w-[220px]">
                <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search by report code, title, case ID, complaint ID, or district..."
                  className="cp-input w-full h-9 pl-9 pr-3 text-xs"
                />
              </div>

              <select
                aria-label="Filter report category"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="cp-input h-9 px-3 text-xs cursor-pointer"
              >
                {categoryOptions.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat === 'All' ? 'All Report Categories' : cat}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter report origin"
                value={originFilter}
                onChange={(e) => setOriginFilter(e.target.value)}
                className="cp-input h-9 px-3 text-xs cursor-pointer"
              >
                <option value="All">All Records (Operational &amp; Sample)</option>
                <option value="Operational">Operational Records Only</option>
                <option value="Sample">Sample / Template Records</option>
              </select>
            </div>

            <button
              type="button"
              onClick={handleExportAllCsv}
              disabled={filteredReports.length === 0}
              className="cp-btn-outline text-xs cursor-pointer disabled:opacity-50"
            >
              <FileSpreadsheet className="w-3.5 h-3.5" />
              Export Index CSV
            </button>
          </div>

          <Panel
            title="Report Management Repository"
            subtitle="Persisted backend dossiers & report records — JSON, Markdown (.md), and CSV exports supported (PDF renderer unavailable)"
            noPadding
          >
            {loading ? (
              <div className="p-8 text-center text-xs text-[#64748B]">
                Loading persisted reports and Classification &amp; Reporting dossiers...
              </div>
            ) : filteredReports.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#64748B]">
                No persisted reports match your current filters.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                      <th className="py-3 px-4">Report Code</th>
                      <th className="py-3 px-3">Title &amp; Origin</th>
                      <th className="py-3 px-3">Category &amp; Evidence</th>
                      <th className="py-3 px-3">Case / Complaints</th>
                      <th className="py-3 px-3">Risk Assessment</th>
                      <th className="py-3 px-3">Created</th>
                      <th className="py-3 px-3">Status</th>
                      <th className="py-3 px-4 text-right">View &amp; Export</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                    {filteredReports.map((rpt) => {
                      const d = rpt.dossier;
                      const tc = d?.tier_counts;
                      return (
                        <tr
                          key={rpt.report_code}
                          className={`hover:bg-[#EAF3FF]/50 ${rpt.isSample ? 'bg-[#F8FAFC]' : ''}`}
                        >
                          <td className="py-3 px-4 font-mono font-semibold text-[#1765C5] whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => handleOpenReportDetail(rpt)}
                              className="hover:underline cursor-pointer"
                            >
                              {rpt.report_code}
                            </button>
                            {rpt.analysis_code && (
                              <div className="text-[10.5px] text-[#64748B] font-normal">
                                {rpt.analysis_code}
                              </div>
                            )}
                          </td>

                          <td className="py-3 px-3">
                            <div className="font-medium text-[#17365D]">{rpt.title}</div>
                            <div className="mt-1 flex flex-wrap gap-1.5 items-center">
                              {rpt.isSample ? (
                                <DemoBadge label="SEEDED SAMPLE" />
                              ) : (
                                <PillBadge variant="blue">Persisted DB Record</PillBadge>
                              )}
                              <span className="text-[11px] text-[#64748B]">{rpt.generated_by}</span>
                            </div>
                          </td>

                          <td className="py-3 px-3 text-xs">
                            <div className="text-[#17365D] font-medium">{rpt.report_category}</div>
                            {tc ? (
                              <div className="text-[11px] text-[#64748B] mt-0.5">
                                {d.consolidated_findings_count} findings (
                                {tc.confirmed_observation} confirmed, {tc.heuristic_signal} heuristic)
                              </div>
                            ) : (
                              <div className="text-[11px] text-[#64748B] mt-0.5">Summary record</div>
                            )}
                          </td>

                          <td className="py-3 px-3 text-xs whitespace-nowrap">
                            <div className="font-mono font-semibold text-[#1765C5]">
                              {rpt.case_code}
                            </div>
                            <div className="text-[#64748B]">
                              {rpt.district}
                              {rpt.complaint_codes.length > 0
                                ? ` • ${rpt.complaint_codes.join(', ')}`
                                : ''}
                            </div>
                          </td>

                          <td className="py-3 px-3 text-xs">
                            {d ? (
                              <div className="space-y-1">
                                <PillBadge variant={getRiskBadgeVariant(d.preliminary_risk_level)}>
                                  Evidence: {d.overall_risk_score}/100 ({d.preliminary_risk_level})
                                </PillBadge>
                                {d.risk_synthesis?.highest_specialist_alert?.available && (
                                  <div className="text-[10.5px] text-[#64748B]">
                                    Specialist Peak: {d.risk_synthesis.highest_specialist_alert.preliminary_risk_level} (
                                    {d.risk_synthesis.highest_specialist_alert.original_risk_score}/100)
                                  </div>
                                )}
                              </div>
                            ) : (
                              <span className="text-[#64748B]">Not Scored</span>
                            )}
                          </td>

                          <td className="py-3 px-3 font-mono text-xs text-[#64748B] whitespace-nowrap">
                            {formatDt(rpt.created_at)}
                          </td>

                          <td className="py-3 px-3 whitespace-nowrap">
                            <PillBadge
                              variant={
                                rpt.status === 'Ready'
                                  ? 'green'
                                  : String(rpt.status || '').includes('Verification')
                                  ? 'amber'
                                  : 'blue'
                              }
                            >
                              {rpt.status}
                            </PillBadge>
                          </td>

                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => handleOpenReportDetail(rpt)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-semibold text-white bg-[#1765C5] hover:bg-[#104A94] transition cursor-pointer"
                              >
                                <Eye className="w-3 h-3" />
                                View
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDownloadJson(rpt)}
                                className="px-2 py-1 rounded text-[11px] font-semibold text-[#1765C5] bg-white border border-[#3478D5] hover:bg-[#1765C5] hover:text-white transition cursor-pointer"
                              >
                                JSON
                              </button>
                              {(rpt.dossier?.markdown_content || rpt.summary_content) && (
                                <button
                                  type="button"
                                  onClick={() => handleDownloadMarkdown(rpt)}
                                  className="px-2 py-1 rounded text-[11px] font-semibold text-[#1765C5] bg-white border border-[#3478D5] hover:bg-[#1765C5] hover:text-white transition cursor-pointer"
                                >
                                  MD
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => handleDownloadRowCsv(rpt)}
                                className="px-2 py-1 rounded text-[11px] font-semibold text-[#1765C5] bg-white border border-[#3478D5] hover:bg-[#1765C5] hover:text-white transition cursor-pointer"
                              >
                                CSV
                              </button>
                            </div>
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
      )}

      {/* TAB 2: DRAFT LEGAL NOTICES */}
      {activeTab === 'notice' && (
        <div className="space-y-4">
          <div className="cp-panel p-3.5 border-[#F59E0B] bg-[#FFFBEB] flex items-center gap-3 text-xs">
            <AlertTriangle className="w-5 h-5 text-[#D97706] shrink-0" />
            <span className="text-[#17365D]">
              <strong>Verification Notice:</strong> Legal notice templates generated here are{' '}
              <span className="text-[#B45309] font-semibold">
                DRAFTS REQUIRING AUTHORISED HUMAN VERIFICATION
              </span>{' '}
              and independent evidentiary authentication prior to signature or issuance.
            </span>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <Panel
              title="Draft Legal Notice Builder"
              subtitle="Working draft templates populated from persisted backend cases"
              icon={Scale}
              showDemoBadge
              demoLabel="DRAFT TEMPLATE ONLY"
              className="lg:col-span-5"
            >
              <div className="space-y-3.5 text-xs">
                <div>
                  <label className="block font-medium text-[#17365D] mb-1">
                    Statutory Provision
                  </label>
                  <select
                    value={noticeType}
                    onChange={(e) => setNoticeType(e.target.value)}
                    className="cp-input w-full h-9 px-3 cursor-pointer"
                  >
                    <option>Section 79(3)(b) IT Act</option>
                    <option>Section 94 BNSS / 91 CrPC (Data Preservation)</option>
                  </select>
                </div>

                <div>
                  <label className="block font-medium text-[#17365D] mb-1">
                    Linked Case ID (Database)
                  </label>
                  <select
                    value={noticeCaseCode}
                    onChange={(e) => setNoticeCaseCode(e.target.value)}
                    className="cp-input w-full h-9 px-3 cursor-pointer"
                  >
                    {investigations.length === 0 ? (
                      <option value="">No investigation cases loaded</option>
                    ) : (
                      investigations.map((c) => (
                        <option key={c.case_code} value={c.case_code}>
                          {c.case_code} — {c.category} ({c.district})
                        </option>
                      ))
                    )}
                  </select>
                </div>

                <div>
                  <label className="block font-medium text-[#17365D] mb-1">
                    Intermediary / Registrar / Bank Nodal
                  </label>
                  <input
                    type="text"
                    value={intermediaryName}
                    onChange={(e) => setIntermediaryName(e.target.value)}
                    className="cp-input w-full h-9 px-3"
                  />
                </div>

                <div>
                  <label className="block font-medium text-[#17365D] mb-1">
                    Action Requested
                  </label>
                  <textarea
                    rows={3}
                    value={actionRequested}
                    onChange={(e) => setActionRequested(e.target.value)}
                    className="cp-input w-full p-2.5"
                  />
                </div>

                <div>
                  <label className="block font-medium text-[#17365D] mb-1">
                    Compliance Window
                  </label>
                  <select
                    value={complianceHours}
                    onChange={(e) => setComplianceHours(e.target.value)}
                    className="cp-input w-full h-9 px-3 cursor-pointer"
                  >
                    <option>24 Hours</option>
                    <option>36 Hours</option>
                    <option>72 Hours</option>
                  </select>
                </div>

                <div className="flex flex-wrap gap-2 pt-2">
                  <button
                    type="button"
                    disabled={!selectedCaseObj}
                    onClick={() => {
                      triggerFileDownload(
                        `DRAFT_Notice_${selectedCaseObj.case_code}.md`,
                        buildNoticeText(),
                        'text/markdown;charset=utf-8'
                      );
                      showToast(`Exported DRAFT_Notice_${selectedCaseObj.case_code}.md`);
                    }}
                    className="cp-btn-primary text-xs cursor-pointer disabled:opacity-50"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export Draft Markdown (.md)
                  </button>
                </div>
              </div>
            </Panel>

            <Panel
              title="Draft Notice Preview"
              subtitle="Requires authorised officer verification & statutory sign-off"
              showDemoBadge
              demoLabel="DRAFT — HUMAN VERIFICATION REQUIRED"
              className="lg:col-span-7"
            >
              <pre className="bg-[#F8FBFF] border border-[#3478D5]/60 rounded-[10px] p-4 text-[12px] font-mono text-[#17365D] whitespace-pre-wrap leading-relaxed overflow-x-auto">
                {buildNoticeText()}
              </pre>
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 3: STORED EVIDENCE ARTIFACT REFERENCES (FROM PERSISTED DOSSIERS) */}
      {activeTab === 'evidence' && (
        <Panel
          title="Evidence Repository & Integrity Observations"
          subtitle="Artifact observations extracted from persisted Classification & Reporting dossiers (no fabricated hashes)"
          icon={FileBadge}
          noPadding
        >
          {evidenceRecords.length === 0 ? (
            <div className="p-8 text-center text-xs text-[#64748B]">
              No stored evidence artifacts referenced in persisted dossiers yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                    <th className="py-3 px-4">Evidence Code</th>
                    <th className="py-3 px-3">Case ID</th>
                    <th className="py-3 px-3">Persisted Observation</th>
                    <th className="py-3 px-3">Integrity Status</th>
                    <th className="py-3 px-4">Logged Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                  {evidenceRecords.map((ev) => (
                    <tr key={ev.evidenceId} className="hover:bg-[#EAF3FF]/50">
                      <td className="py-3 px-4 font-mono font-semibold text-[#1765C5] whitespace-nowrap">
                        {ev.evidenceId}
                      </td>
                      <td className="py-3 px-3 font-mono text-[#17365D] whitespace-nowrap">
                        {ev.caseCode}
                      </td>
                      <td className="py-3 px-3 text-xs text-[#17365D]">
                        <div>{ev.description}</div>
                        {ev.gapDetail && (
                          <div className="text-[11px] text-[#B45309] mt-0.5">{ev.gapDetail}</div>
                        )}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <PillBadge
                          variant={ev.gapDetail ? 'amber' : 'blue'}
                        >
                          {ev.status}
                        </PillBadge>
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-[#64748B] whitespace-nowrap">
                        {formatDt(ev.timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* PERSISTED REPORT DETAIL MODAL */}
      <Modal
        isOpen={Boolean(activeDetail)}
        onClose={() => setActiveDetail(null)}
        title={detailRow ? `Report Details — ${detailRow.report_code}` : 'Report Details'}
        subtitle={
          detailDossier
            ? `${detailDossier.report_category} • Analysis ${detailDossier.analysis_code} • ${detailRow?.status}`
            : `${detailRow?.report_category || 'Report'} • ${detailRow?.status || ''}`
        }
      >
        {activeDetail && (
          <div className="space-y-4 text-xs max-h-[75vh] overflow-y-auto pr-1">
            {detailLoading && (
              <div className="text-xs text-[#1765C5] font-medium">
                Loading full persisted report details from backend...
              </div>
            )}

            {detailError && (
              <div className="p-2.5 rounded bg-[#FEF2F2] border border-[#DC3545]/40 text-[#991B1B]">
                {detailError}
              </div>
            )}

            {/* Header Metadata & Origin Notice */}
            <div className="cp-panel-compact p-3.5 bg-[#F8FBFF] space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  {detailRow?.isSample ? (
                    <DemoBadge label="SEEDED SAMPLE RECORD" />
                  ) : (
                    <PillBadge variant="blue">Persisted Operational Record</PillBadge>
                  )}
                  <PillBadge variant={getRiskBadgeVariant(detailRow?.status)}>
                    {detailRow?.status}
                  </PillBadge>
                </div>
                <span className="font-mono text-[11px] text-[#64748B]">
                  Created: {formatDt(detailDossier?.created_at || detailRow?.created_at)}
                </span>
              </div>

              <h3 className="text-sm font-bold text-[#17365D]">{detailRow?.title}</h3>

              <div className="flex flex-wrap gap-2 text-[11px] text-[#475569]">
                <span>
                  Case(s):{' '}
                  {detailRow?.cases_in_scope?.length > 0 ? (
                    detailRow.cases_in_scope.map((cid) => (
                      <button
                        key={cid}
                        type="button"
                        onClick={() => {
                          setActiveDetail(null);
                          navigate(`/investigations?tab=detail&case=${cid}`);
                        }}
                        className="ml-1 font-mono font-semibold text-[#1765C5] hover:underline cursor-pointer"
                      >
                        {cid}
                      </button>
                    ))
                  ) : (
                    <strong className="font-mono">{detailRow?.case_code}</strong>
                  )}
                </span>
                {detailRow?.complaint_codes?.length > 0 && (
                  <span>
                    &bull; Complaints: <strong className="font-mono">{detailRow.complaint_codes.join(', ')}</strong>
                  </span>
                )}
                <span>&bull; District: <strong>{detailRow?.district}</strong></span>
              </div>

              <p className="text-[11px] text-[#64748B] border-t border-[#B7D0EC]/70 pt-2">
                Exact identifier matches or heuristic URL similarities are analytical leads requiring authorised officer verification — they do not independently prove criminal guilt, account ownership, or common perpetrator identity.
              </p>
            </div>

            {/* Full Dossier Sections (when Classification & Reporting dossier exists) */}
            {detailDossier ? (
              <>
                {/* Risk Synthesis & Specialist Alert Preservation */}
                <div className="cp-panel-compact p-3.5 bg-white space-y-2.5">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <div className="font-bold text-[#17365D] flex items-center gap-1.5">
                      <ShieldAlert className="w-4 h-4 text-[#1765C5]" />
                      Risk Synthesis &amp; Specialist Scores
                    </div>
                    <PillBadge variant={getRiskBadgeVariant(detailDossier.preliminary_risk_level)}>
                      Evidence Score: {detailDossier.overall_risk_score}/100 ({detailDossier.preliminary_risk_level})
                    </PillBadge>
                  </div>

                  {detailDossier.risk_synthesis?.overall_alert_posture && (
                    <div className="text-xs font-semibold text-[#1765C5]">
                      {detailDossier.risk_synthesis.overall_alert_posture}
                    </div>
                  )}

                  {detailDossier.risk_synthesis?.alert_divergence_explanation && (
                    <p className="text-[#475569] leading-relaxed">
                      {detailDossier.risk_synthesis.alert_divergence_explanation}
                    </p>
                  )}

                  {detailDossier.risk_synthesis?.specialist_preliminary_risks && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                      {Object.entries(detailDossier.risk_synthesis.specialist_preliminary_risks).map(
                        ([key, sp]) => (
                          <div key={key} className="p-2 rounded bg-[#EDF5FD] border border-[#B7D0EC] text-[11px]">
                            <div className="flex items-center justify-between gap-1 font-semibold text-[#17365D]">
                              <span>{key.replace(/_/g, ' ').toUpperCase()}</span>
                              <PillBadge variant={getRiskBadgeVariant(sp.preliminary_risk_level)}>
                                {sp.available
                                  ? `${sp.preliminary_risk_level} (${sp.original_risk_score}/100)`
                                  : 'Unavailable'}
                              </PillBadge>
                            </div>
                            {sp.rubric && <div className="text-[#64748B] mt-0.5">{sp.rubric}</div>}
                          </div>
                        )
                      )}
                    </div>
                  )}
                </div>

                {/* Evidence Tier Breakdown */}
                <div className="cp-panel-compact p-3.5 bg-white space-y-2.5">
                  <div className="font-bold text-[#17365D]">
                    Consolidated Evidence Tiers &amp; Provenance ({deduplicatedDetailFindings.length})
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <PillBadge variant="green">
                      Confirmed Observation: {detailDossier.tier_counts?.confirmed_observation ?? 0}
                    </PillBadge>
                    <PillBadge variant="blue">
                      Exact Match (Unverified External):{' '}
                      {detailDossier.tier_counts?.exact_identifier_match ?? 0}
                    </PillBadge>
                    <PillBadge variant="amber">
                      Heuristic Signal: {detailDossier.tier_counts?.heuristic_signal ?? 0}
                    </PillBadge>
                    <PillBadge variant="slate">
                      Unverified / Demo / Empty:{' '}
                      {detailDossier.tier_counts?.unverified_or_demo_intelligence ?? 0}
                    </PillBadge>
                  </div>

                  <div className="space-y-2">
                    {deduplicatedDetailFindings.map((f) => {
                      const meta = getTierMeta(f.evidence_tier);
                      return (
                        <div key={f.item_code} className="p-2.5 rounded border border-[#B7D0EC] bg-[#F8FBFF]">
                          <div className="flex items-center justify-between gap-2 flex-wrap">
                            <span className="font-semibold text-[#17365D]">
                              {f.item_code}: {f.title}
                            </span>
                            <div className="flex items-center gap-1.5">
                              <PillBadge variant={meta.variant}>{meta.label}</PillBadge>
                              <PillBadge variant="slate">{f.factual_verification_status}</PillBadge>
                            </div>
                          </div>
                          <p className="text-[#64748B] mt-1">{f.description}</p>
                          <div className="text-[11px] text-[#475569] mt-1">
                            Source: <strong>{f.source_agent}</strong>
                            {f.masked_indicators?.length > 0 && (
                              <> &bull; Indicators: <span className="font-mono">{f.masked_indicators.join(', ')}</span></>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Contradictions, Missing Information & Unavailable Integrations */}
                <div className="cp-panel-compact p-3.5 bg-white space-y-2">
                  <div className="font-bold text-[#17365D]">
                    Contradictions, Missing Information &amp; Integration Limits
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
                    <div className="p-2 rounded bg-[#EDF5FD]">
                      <div className="text-[#64748B]">Contradictions</div>
                      <div className="font-bold text-[#17365D]">
                        {detailDossier.gaps_and_contradictions?.counts?.substantive_contradictions_count ??
                          detailDossier.contradictions_count ??
                          0}
                      </div>
                    </div>
                    <div className="p-2 rounded bg-[#EDF5FD]">
                      <div className="text-[#64748B]">Normalization Diffs</div>
                      <div className="font-bold text-[#17365D]">
                        {detailDossier.gaps_and_contradictions?.counts?.category_normalization_differences_count ?? 0}
                      </div>
                    </div>
                    <div className="p-2 rounded bg-[#EDF5FD]">
                      <div className="text-[#64748B]">Missing Evidence</div>
                      <div className="font-bold text-[#B45309]">
                        {detailDossier.gaps_and_contradictions?.counts?.missing_evidence_items_count ?? 0}
                      </div>
                    </div>
                    <div className="p-2 rounded bg-[#EDF5FD]">
                      <div className="text-[#64748B]">Unresolved Questions</div>
                      <div className="font-bold text-[#17365D]">
                        {detailDossier.gaps_and_contradictions?.counts?.unresolved_questions_count ?? 0}
                      </div>
                    </div>
                  </div>

                  {(detailDossier.gaps_and_contradictions?.missing_evidence || []).length > 0 && (
                    <ul className="list-disc list-inside text-[11px] text-[#64748B] space-y-0.5 pt-1">
                      {detailDossier.gaps_and_contradictions.missing_evidence.map((m, idx) => (
                        <li key={idx}>
                          <strong className="text-[#17365D]">{m.source_agent}:</strong> {m.detail}
                        </li>
                      ))}
                    </ul>
                  )}

                  {(detailDossier.evidence_availability_matrix?.unavailable || []).length > 0 && (
                    <div className="pt-1 border-t border-[#EAF3FF] text-[11px] text-[#64748B]">
                      <strong>Unavailable External Integrations:</strong>{' '}
                      {detailDossier.evidence_availability_matrix.unavailable
                        .map((u) => u.integration)
                        .join(' • ')}
                    </div>
                  )}
                </div>

                {/* Unverified LLM Contextual Synthesis (if present) */}
                {detailDossier.structured_report?.llm_contextual_synthesis?.content && (
                  <div className="cp-panel-compact p-3.5 bg-[#FFFBEB] border-[#F59E0B] space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-bold text-[#92400E]">
                        Unverified LLM Analytical Assistance (Contextual Only)
                      </span>
                      <PillBadge variant="amber">
                        {detailDossier.structured_report.llm_contextual_synthesis.model}
                      </PillBadge>
                    </div>
                    <p className="text-[#78350F] leading-relaxed">
                      {detailDossier.structured_report.llm_contextual_synthesis.content}
                    </p>
                  </div>
                )}

                {/* Officer Review Checklist */}
                {(detailDossier.structured_report?.officer_review_checklist || []).length > 0 && (
                  <div className="cp-panel-compact p-3.5 bg-white space-y-1.5">
                    <div className="font-bold text-[#17365D] flex items-center gap-1.5">
                      <CheckCircle2 className="w-4 h-4 text-[#1765C5]" />
                      Officer Verification Checklist
                    </div>
                    <ul className="space-y-1 text-[11px] text-[#475569]">
                      {detailDossier.structured_report.officer_review_checklist.map((chk) => (
                        <li key={chk.check_id}>
                          <strong className="text-[#17365D]">
                            [{chk.check_id}] {chk.area}:
                          </strong>{' '}
                          {chk.review_item}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Markdown Preview */}
                {detailDossier.markdown_content && (
                  <div className="cp-panel-compact p-3.5 bg-[#F8FBFF]">
                    <div className="font-bold text-[#17365D] mb-1.5">Persisted Markdown Dossier</div>
                    <pre className="text-[11px] font-mono text-[#17365D] whitespace-pre-wrap leading-relaxed max-h-64 overflow-y-auto">
                      {detailDossier.markdown_content}
                    </pre>
                  </div>
                )}
              </>
            ) : (
              /* Non-dossier Summary / Draft Report Record (/api/v1/reports) */
              <div className="cp-panel-compact p-3.5 bg-white space-y-2">
                <div className="font-bold text-[#17365D]">Persisted Summary Content</div>
                <pre className="text-[11.5px] font-mono text-[#17365D] whitespace-pre-wrap bg-[#F8FBFF] p-3 rounded border border-[#B7D0EC]">
                  {detailReport?.summary_content || detailRow?.summary_content || 'No content available.'}
                </pre>
              </div>
            )}

            {/* Honest Export Footer */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#B7D0EC]">
              <span className="text-[11px] text-[#64748B]">
                PDF rendering unavailable (no server PDF renderer configured). JSON &amp; Markdown supported.
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleDownloadJson(detailRow, detailDossier)}
                  className="cp-btn-outline text-xs cursor-pointer"
                >
                  <FileCode2 className="w-3.5 h-3.5" />
                  Download JSON
                </button>
                {(detailDossier?.markdown_content || detailReport?.summary_content || detailRow?.summary_content) && (
                  <button
                    type="button"
                    onClick={() => handleDownloadMarkdown(detailRow, detailDossier)}
                    className="cp-btn-primary text-xs cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download Markdown
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setActiveDetail(null)}
                  className="cp-btn-outline text-xs cursor-pointer"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
