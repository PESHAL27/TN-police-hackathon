import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ArrowUpDown,
  CheckCircle2,
  ClipboardCopy,
  Cpu,
  FileSearch,
  FileSpreadsheet,
  FolderSearch,
  Globe,
  Link2,
  Network,
  Plus,
  RefreshCw,
  Search,
  Shield,
  Upload,
} from 'lucide-react';
import { Panel } from '../components/ui/Panel';
import { Tabs } from '../components/ui/Tabs';
import { PillBadge, RiskDotStatus, RiskScoreText } from '../components/ui/StatusBadge';
import { Modal } from '../components/ui/Modal';
import { Pagination } from '../components/ui/Pagination';
import { CorrelationNetworkGraph } from '../components/graphs/CorrelationNetworkGraph';
import { CaseDetailIntelligenceView } from '../components/investigations/CaseDetailIntelligenceView';
import { InvestigationPipelineTab } from '../components/investigations/InvestigationPipelineTab';
import { OfficerCommandCenterTab } from '../components/investigations/OfficerCommandCenterTab';
import { sortRows } from '../utils/formatters';
import { cyberPatrolApi } from '../services/apiClient';

function formatDt(val) {
  if (!val) return '—';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val).slice(0, 16).replace('T', ' ');
  return d.toLocaleString('en-IN', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function mapApiComplaint(item) {
  return {
    id: item.id,
    complaintId: item.complaint_code,
    ncrpAck: item.ncrp_ack_no,
    complainantDistrict: item.district,
    category: item.category,
    channel: item.channel,
    submittedAt: formatDt(item.created_at),
    lossAmount: `₹${Number(item.loss_amount_inr || 0).toLocaleString('en-IN')}`,
    triageStatus: item.triage_status,
    priority: item.priority,
    caseId: item.case_id,
  };
}

export function InvestigationsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialTab = searchParams.get('tab') || 'cases';
  const initialCaseParam = searchParams.get('case') || '';

  const [activeTab, setActiveTab] = useState(initialTab);
  const [query, setQuery] = useState(initialTab === 'detail' ? '' : initialCaseParam);
  const [districtFilter, setDistrictFilter] = useState('All');
  const [riskFilter, setRiskFilter] = useState('All');
  const [indicatorTypeFilter, setIndicatorTypeFilter] = useState('All');
  const [sortKey, setSortKey] = useState('risk_score');
  const [sortDir, setSortDir] = useState('desc');
  const [page, setPage] = useState(1);
  const pageSize = 5;

  const [reloadNonce, setReloadNonce] = useState(0);
  const [workspace, setWorkspace] = useState({
    loading: true,
    cases: [],
    casesError: '',
    complaints: [],
    complaintsError: '',
    indicators: [],
    indicatorsError: '',
    websites: [],
    websitesError: '',
    websiteInspections: [],
    orchestratorRuns: [],
    runsError: '',
    reports: [],
    reportsError: '',
  });

  const [selectedCaseCode, setSelectedCaseCode] = useState(initialCaseParam);
  const [selectedWebsite, setSelectedWebsite] = useState(null);
  const [inspectUrlInput, setInspectUrlInput] = useState('');
  const [isInspectingWebsite, setIsInspectingWebsite] = useState(false);
  const [inspectWebsiteError, setInspectWebsiteError] = useState('');
  const [showNewComplaintModal, setShowNewComplaintModal] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [isSubmittingComplaint, setIsSubmittingComplaint] = useState(false);
  const [complaintFormError, setComplaintFormError] = useState('');
  const [copiedId, setCopiedId] = useState('');

  const [uploadedBatch, setUploadedBatch] = useState(null);
  const [uploadError, setUploadError] = useState('');

  const [newComplaint, setNewComplaint] = useState({
    ncrpAck: '',
    district: 'Chennai',
    category: 'Loan App Scams',
    channel: 'NCRP Portal',
    lossAmount: '',
    priority: 'High',
  });

  const refreshWorkspace = useCallback(() => {
    setReloadNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    let active = true;
    setWorkspace((prev) => ({ ...prev, loading: true }));

    Promise.allSettled([
      cyberPatrolApi.listInvestigations('?limit=500'),
      cyberPatrolApi.listComplaints('?limit=500'),
      cyberPatrolApi.listIndicators(),
      cyberPatrolApi.listWebsiteResults('?limit=15'),
      cyberPatrolApi.listOrchestratorRuns('?limit=20'),
      cyberPatrolApi.listReports(),
      cyberPatrolApi.listWebsiteInspections('?limit=100'),
    ]).then(([caseRes, compRes, indRes, wiRes, runRes, repRes, inspRes]) => {
      if (!active) return;

      const apiCases = caseRes.status === 'fulfilled' ? caseRes.value : [];
      const apiComplaints =
        compRes.status === 'fulfilled' ? compRes.value.map(mapApiComplaint) : [];
      const apiIndicators = indRes.status === 'fulfilled' ? indRes.value : [];

      const domainMap = new Map();
      if (wiRes.status === 'fulfilled') {
        for (const run of wiRes.value?.items || []) {
          for (const dom of run.investigated_domains || []) {
            const key = dom.domain_hash || dom.canonical_domain;
            if (key && !domainMap.has(key)) {
              domainMap.set(key, {
                ...dom,
                analysis_code: run.analysis_code,
              });
            }
          }
        }
      }
      const apiWebsites = Array.from(domainMap.values());
      const apiWebsiteInspections =
        inspRes.status === 'fulfilled' ? inspRes.value?.items || [] : [];
      const apiRuns = runRes.status === 'fulfilled' ? runRes.value?.items || [] : [];
      const apiReports = repRes.status === 'fulfilled' ? repRes.value : [];

      setWorkspace({
        loading: false,
        cases: apiCases,
        casesError:
          caseRes.status === 'rejected'
            ? caseRes.reason?.message || 'Failed to load investigation cases.'
            : '',
        complaints: apiComplaints,
        complaintsError:
          compRes.status === 'rejected'
            ? compRes.reason?.message || 'Failed to load complaints.'
            : '',
        indicators: apiIndicators,
        indicatorsError:
          indRes.status === 'rejected'
            ? indRes.reason?.message || 'Failed to load extracted indicators.'
            : '',
        websites: apiWebsites,
        websitesError:
          wiRes.status === 'rejected'
            ? wiRes.reason?.message || 'Failed to load website investigations.'
            : '',
        websiteInspections: apiWebsiteInspections,
        orchestratorRuns: apiRuns,
        runsError:
          runRes.status === 'rejected'
            ? runRes.reason?.message || 'Failed to load orchestration runs.'
            : '',
        reports: apiReports,
        reportsError:
          repRes.status === 'rejected'
            ? repRes.reason?.message || 'Failed to load reports.'
            : '',
      });

      setSelectedWebsite((prev) => {
        if (prev) {
          const updated = apiWebsites.find(
            (w) =>
              (w.domain_hash || w.canonical_domain) ===
              (prev.domain_hash || prev.canonical_domain)
          );
          if (updated) return updated;
        }
        return apiWebsites[0] || null;
      });
      setSelectedCaseCode((prev) => {
        if (prev && apiCases.some((c) => c.case_code === prev)) return prev;
        return apiCases[0]?.case_code || '';
      });
    });

    return () => {
      active = false;
    };
  }, [reloadNonce]);

  useEffect(() => {
    const tabFromUrl = searchParams.get('tab');
    const caseFromUrl = searchParams.get('case');
    if (tabFromUrl) setActiveTab(tabFromUrl);
    if (caseFromUrl) {
      setSelectedCaseCode(caseFromUrl);
      if (tabFromUrl !== 'detail') setQuery(caseFromUrl);
    }
  }, [searchParams]);

  const handleTabChange = (tabId) => {
    setActiveTab(tabId);
    setPage(1);
    const next = new URLSearchParams(searchParams);
    next.set('tab', tabId);
    setSearchParams(next);
  };

  const openCaseDetail = (caseItem) => {
    const code = caseItem?.case_code || caseItem?.id || '';
    if (code) {
      setSelectedCaseCode(code);
      const next = new URLSearchParams(searchParams);
      next.set('tab', 'detail');
      next.set('case', code);
      setSearchParams(next);
      setActiveTab('detail');
    } else {
      handleTabChange('detail');
    }
  };

  const toggleSort = (key) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir('desc');
    }
  };

  const caseCodeById = useMemo(() => {
    const map = {};
    for (const c of workspace.cases) {
      map[c.id] = c.case_code;
    }
    return map;
  }, [workspace.cases]);

  const districts = useMemo(() => {
    const set = new Set([
      ...workspace.cases.map((c) => c.district),
      ...workspace.complaints.map((c) => c.complainantDistrict),
    ]);
    return ['All', ...Array.from(set).filter(Boolean)];
  }, [workspace.cases, workspace.complaints]);

  const filteredCases = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = workspace.cases.filter((c) => {
      const matchesQuery =
        !q ||
        String(c.case_code || '').toLowerCase().includes(q) ||
        String(c.category || '').toLowerCase().includes(q) ||
        String(c.district || '').toLowerCase().includes(q) ||
        String(c.ncrp_ref || '').toLowerCase().includes(q) ||
        String(c.title || '').toLowerCase().includes(q);
      const matchesDistrict = districtFilter === 'All' || c.district === districtFilter;
      const matchesRisk = riskFilter === 'All' || c.risk_level === riskFilter;
      return matchesQuery && matchesDistrict && matchesRisk;
    });
    return sortRows(list, sortKey, sortDir);
  }, [workspace.cases, query, districtFilter, riskFilter, sortKey, sortDir]);

  const totalCasePages = Math.max(1, Math.ceil(filteredCases.length / pageSize));
  const paginatedCases = filteredCases.slice((page - 1) * pageSize, page * pageSize);

  const filteredComplaints = useMemo(() => {
    const q = query.trim().toLowerCase();
    return workspace.complaints.filter((c) => {
      const matchesQuery =
        !q ||
        c.complaintId.toLowerCase().includes(q) ||
        c.ncrpAck.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q) ||
        c.complainantDistrict.toLowerCase().includes(q);
      const matchesDistrict =
        districtFilter === 'All' || c.complainantDistrict === districtFilter;
      const matchesRisk = riskFilter === 'All' || c.priority === riskFilter;
      return matchesQuery && matchesDistrict && matchesRisk;
    });
  }, [workspace.complaints, query, districtFilter, riskFilter]);

  const filteredWebsites = useMemo(() => {
    const q = query.trim().toLowerCase();
    return workspace.websites.filter((w) => {
      const caseStr = (w.case_codes || []).join(' ').toLowerCase();
      const urlStr = (w.defanged_urls || []).join(' ').toLowerCase();
      return (
        !q ||
        caseStr.includes(q) ||
        String(w.defanged_domain || '').toLowerCase().includes(q) ||
        String(w.canonical_domain || '').toLowerCase().includes(q) ||
        urlStr.includes(q)
      );
    });
  }, [workspace.websites, query]);

  const filteredIndicators = useMemo(() => {
    const q = query.trim().toLowerCase();
    return workspace.indicators.filter((ind) => {
      const caseCode = caseCodeById[ind.case_id] || String(ind.case_id || '');
      const matchesQuery =
        !q ||
        caseCode.toLowerCase().includes(q) ||
        String(ind.indicator_value || '').toLowerCase().includes(q) ||
        String(ind.relationship_note || '').toLowerCase().includes(q) ||
        String(ind.indicator_code || '').toLowerCase().includes(q);
      const matchesType =
        indicatorTypeFilter === 'All' || ind.indicator_type === indicatorTypeFilter;
      return matchesQuery && matchesType;
    });
  }, [workspace.indicators, caseCodeById, query, indicatorTypeFilter]);

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadError('');

    const ext = file.name.split('.').pop()?.toLowerCase();
    if (!['csv', 'xlsx'].includes(ext || '')) {
      setUploadError('Unsupported format. Please select a .csv or .xlsx file.');
      return;
    }

    setIsUploading(true);
    try {
      const res = await cyberPatrolApi.uploadComplaintsDataset(file);
      setUploadedBatch({
        fileName: res.original_filename,
        fileSize: `${(file.size / 1024).toFixed(1)} KB`,
        type: ext.toUpperCase(),
        totalRows: res.total_rows,
        backendResult: res,
        headers: Object.values(res.column_mapping_used || {}),
      });
      refreshWorkspace();
    } catch (err) {
      setUploadError(err?.message || 'Upload failed.');
    } finally {
      setIsUploading(false);
    }
  };

  const handleCreateComplaint = async (e) => {
    e.preventDefault();
    setComplaintFormError('');
    const numericLoss = Number(String(newComplaint.lossAmount || '0').replace(/[^0-9.]/g, '')) || 0;

    setIsSubmittingComplaint(true);
    try {
      await cyberPatrolApi.createComplaint({
        ncrp_ack_no: newComplaint.ncrpAck.trim() || `3290426001${90500 + workspace.complaints.length}`,
        district: newComplaint.district,
        category: newComplaint.category,
        channel: newComplaint.channel,
        loss_amount_inr: numericLoss,
        priority: newComplaint.priority,
      });
      setShowNewComplaintModal(false);
      setNewComplaint({
        ncrpAck: '',
        district: 'Chennai',
        category: 'Loan App Scams',
        channel: 'NCRP Portal',
        lossAmount: '',
        priority: 'High',
      });
      refreshWorkspace();
    } catch (err) {
      setComplaintFormError(err?.message || 'Failed to register complaint.');
    } finally {
      setIsSubmittingComplaint(false);
    }
  };

  const copyValue = (id, val) => {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(val).catch(() => {});
    }
    setCopiedId(id);
    setTimeout(() => setCopiedId(''), 1500);
  };

  const tabs = [
    { id: 'cases', label: 'Case Records', icon: FolderSearch, count: workspace.cases.length },
    { id: 'complaints', label: 'Complaint Management', icon: FileSpreadsheet, count: workspace.complaints.length },
    { id: 'websites', label: 'Website Investigation', icon: Globe },
    { id: 'indicators', label: 'Indicator Explorer', icon: Link2 },
    { id: 'network', label: 'Correlation Network', icon: Network },
    { id: 'detail', label: 'Case Detail View', icon: FileSearch },
    { id: 'pipeline', label: 'AI Pipeline', icon: Cpu },
    { id: 'command', label: 'Officer Command', icon: Shield },
  ];

  const showFilterBar = ['cases', 'complaints', 'websites', 'indicators'].includes(activeTab);

  const anyError = Boolean(
    workspace.casesError ||
      workspace.complaintsError ||
      workspace.indicatorsError ||
      workspace.websitesError
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-[22px] font-bold text-[#17365D] tracking-tight">
              Investigations Workspace
            </h1>
            {workspace.loading ? (
              <PillBadge variant="slate">LOADING</PillBadge>
            ) : workspace.casesError && workspace.complaintsError ? (
              <PillBadge variant="red">BACKEND OFFLINE</PillBadge>
            ) : anyError ? (
              <PillBadge variant="amber">PARTIAL SYNC</PillBadge>
            ) : (
              <PillBadge variant="blue">LIVE BACKEND</PillBadge>
            )}
          </div>
          <p className="text-[12.5px] text-[#64748B] mt-0.5">
            Complaint intake, website forensics, indicator correlation graph, orchestrator pipeline &amp; officer queue
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={refreshWorkspace}
            className="cp-btn-outline text-xs"
            title="Refresh investigations workspace"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => {
              handleTabChange('complaints');
              setShowNewComplaintModal(true);
            }}
            className="cp-btn-primary text-xs"
          >
            <Plus className="w-4 h-4" />
            Register Complaint
          </button>
        </div>
      </div>

      <Tabs tabs={tabs} activeTab={activeTab} onChange={handleTabChange} />

      {/* Shared Search & Filter Strip */}
      {showFilterBar && (
        <div className="cp-panel p-3 flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search Case ID, NCRP Ack, domain, UPI ID, phone, or district..."
              className="cp-input w-full h-9 pl-9 pr-3 text-xs"
            />
          </div>

          {(activeTab === 'cases' || activeTab === 'complaints') && (
            <>
              <select
                aria-label="Filter by district"
                value={districtFilter}
                onChange={(e) => {
                  setDistrictFilter(e.target.value);
                  setPage(1);
                }}
                className="cp-input h-9 px-3 text-xs cursor-pointer"
              >
                {districts.map((d) => (
                  <option key={d} value={d}>
                    {d === 'All' ? 'All Districts' : d}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter by risk level"
                value={riskFilter}
                onChange={(e) => {
                  setRiskFilter(e.target.value);
                  setPage(1);
                }}
                className="cp-input h-9 px-3 text-xs cursor-pointer"
              >
                <option value="All">All Risk Levels</option>
                <option value="Critical">Critical Risk</option>
                <option value="High">High Risk</option>
                <option value="Medium">Medium Risk</option>
                <option value="Low">Low Risk</option>
              </select>
            </>
          )}

          {activeTab === 'indicators' && (
            <select
              aria-label="Filter by indicator type"
              value={indicatorTypeFilter}
              onChange={(e) => setIndicatorTypeFilter(e.target.value)}
              className="cp-input h-9 px-3 text-xs cursor-pointer"
            >
              <option value="All">All Indicator Types</option>
              <option value="Phone Number">Phone Numbers</option>
              <option value="Email Address">Email Addresses</option>
              <option value="UPI ID">UPI IDs</option>
              <option value="Bank Account">Bank Accounts</option>
              <option value="URL">URLs</option>
              <option value="Domain">Domains</option>
              <option value="IP Address">IP Addresses</option>
              <option value="Transaction ID">Transaction IDs</option>
            </select>
          )}

          {(query || districtFilter !== 'All' || riskFilter !== 'All' || indicatorTypeFilter !== 'All') && (
            <button
              type="button"
              onClick={() => {
                setQuery('');
                setDistrictFilter('All');
                setRiskFilter('All');
                setIndicatorTypeFilter('All');
                setPage(1);
              }}
              className="text-xs font-semibold text-[#1765C5] hover:underline cursor-pointer"
            >
              Reset Filters
            </button>
          )}
        </div>
      )}

      {/* TAB 1: CASE RECORDS */}
      {activeTab === 'cases' && (
        <Panel
          title="Investigation Case Records"
          subtitle="Sortable & paginated Tamil Nadu cybercrime dossiers from SQLite database"
          noPadding
        >
          {workspace.loading ? (
            <div className="p-8 text-center text-xs text-[#64748B]">
              Loading investigation case records from backend...
            </div>
          ) : workspace.casesError ? (
            <div className="p-8 text-center text-xs text-[#991B1B]">
              <p>{workspace.casesError}</p>
              <button type="button" onClick={refreshWorkspace} className="mt-2 cp-btn-outline text-xs">
                Retry
              </button>
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                      <th className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => toggleSort('case_code')}
                          className="inline-flex items-center gap-1 hover:text-[#1765C5] cursor-pointer"
                        >
                          Case ID <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-3 px-3">NCRP Ref</th>
                      <th className="py-3 px-3">Category</th>
                      <th className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => toggleSort('district')}
                          className="inline-flex items-center gap-1 hover:text-[#1765C5] cursor-pointer"
                        >
                          District <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-3 px-3">Last Updated</th>
                      <th className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => toggleSort('risk_score')}
                          className="inline-flex items-center gap-1 hover:text-[#1765C5] cursor-pointer"
                        >
                          Risk <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-3 px-3">Status</th>
                      <th className="py-3 px-4 text-right">Dossier</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                    {paginatedCases.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="py-8 text-center text-xs text-[#64748B]">
                          {workspace.cases.length === 0
                            ? 'No investigation cases persisted in the database yet.'
                            : 'No case records match your current search/filter criteria.'}
                        </td>
                      </tr>
                    ) : (
                      paginatedCases.map((c) => (
                        <tr key={c.case_code} className="hover:bg-[#EAF3FF]/50 transition-colors">
                          <td className="py-3 px-4 font-mono font-semibold text-[#1765C5] whitespace-nowrap">
                            {c.case_code}
                          </td>
                          <td className="py-3 px-3 font-mono text-xs text-[#64748B] whitespace-nowrap">
                            {c.ncrp_ref}
                          </td>
                          <td className="py-3 px-3 text-[#17365D] whitespace-nowrap">{c.category}</td>
                          <td className="py-3 px-3 text-[#64748B] whitespace-nowrap">{c.district}</td>
                          <td className="py-3 px-3 text-xs text-[#64748B] whitespace-nowrap font-mono">
                            {formatDt(c.updated_at || c.created_at)}
                          </td>
                          <td className="py-3 px-3 whitespace-nowrap">
                            <div className="flex items-center gap-2">
                              <RiskScoreText score={c.risk_score} level={c.risk_level} />
                              <RiskDotStatus level={c.risk_level} />
                            </div>
                          </td>
                          <td className="py-3 px-3 whitespace-nowrap">
                            <PillBadge
                              variant={
                                c.case_status === 'Resolved' || c.case_status === 'Closed'
                                  ? 'green'
                                  : c.case_status === 'Awaiting Review'
                                  ? 'amber'
                                  : 'blue'
                              }
                            >
                              {c.case_status}
                            </PillBadge>
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => openCaseDetail(c)}
                              className="px-2.5 py-1 rounded-md text-xs font-medium text-[#1765C5] bg-white border border-[#3478D5] hover:bg-[#1765C5] hover:text-white transition cursor-pointer"
                            >
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              <Pagination
                currentPage={page}
                totalPages={totalCasePages}
                totalItems={filteredCases.length}
                onPageChange={setPage}
              />
            </>
          )}
        </Panel>
      )}

      {/* TAB 2: COMPLAINT MANAGEMENT & EXCEL/CSV UPLOAD */}
      {activeTab === 'complaints' && (
        <div className="space-y-4">
          <Panel
            title="Complaint Dataset Upload (CSV & Excel)"
            subtitle="Stage NCRP or 1930 Helpline complaint sheets for FastAPI backend ingestion"
            icon={Upload}
          >
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-center">
              <div className="lg:col-span-7">
                <label className="flex flex-col sm:flex-row items-center justify-between gap-4 p-4 rounded-[10px] border border-dashed border-[#3478D5] bg-[#EAF3FF]/50 hover:bg-[#EAF3FF] transition cursor-pointer">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-full bg-white border border-[#3478D5]/50 text-[#1765C5] flex items-center justify-center shrink-0">
                      <FileSpreadsheet className="w-5 h-5" />
                    </div>
                    <div>
                      <div className="text-sm font-semibold text-[#17365D]">
                        Upload Complaint Dataset (.csv, .xlsx)
                      </div>
                      <div className="text-xs text-[#64748B] mt-0.5">
                        {isUploading
                          ? 'Uploading and validating dataset via FastAPI...'
                          : 'Connected to FastAPI `/complaints/upload` (Pandas + OpenPyXL validation).'}
                      </div>
                    </div>
                  </div>
                  <span className="cp-btn-outline text-xs shrink-0">
                    {isUploading ? 'Uploading...' : 'Select File'}
                  </span>
                  <input
                    type="file"
                    accept=".csv,.xlsx"
                    disabled={isUploading}
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                </label>
                {uploadError && (
                  <p className="text-xs font-medium text-[#DC3545] mt-2">{uploadError}</p>
                )}
              </div>

              <div className="lg:col-span-5 cp-panel-compact p-3.5">
                <div className="text-xs font-semibold text-[#17365D]">
                  Supported NCRP Export Columns
                </div>
                <p className="text-[11.5px] font-mono text-[#64748B] mt-1 leading-relaxed">
                  Ack_No, District, Category, Incident_Date, Loss_INR, Suspect_URL, Suspect_UPI
                </p>
              </div>
            </div>

            {uploadedBatch && (
              <div className="mt-4 cp-panel-compact p-4 bg-white">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#B7D0EC]">
                  <div>
                    <div className="text-xs font-semibold text-[#17365D]">
                      Ingested Dataset: {uploadedBatch.fileName} ({uploadedBatch.fileSize})
                    </div>
                    <div className="text-[11px] text-[#64748B] mt-0.5">
                      Format: {uploadedBatch.type} • {uploadedBatch.totalRows} data rows detected
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <PillBadge variant="green">
                      Imported {uploadedBatch.backendResult.imported_rows} • Duplicates{' '}
                      {uploadedBatch.backendResult.duplicate_rows} • Invalid{' '}
                      {uploadedBatch.backendResult.invalid_rows}
                    </PillBadge>
                    <button
                      type="button"
                      onClick={() => setUploadedBatch(null)}
                      className="text-xs font-medium text-[#64748B] hover:text-[#17365D] cursor-pointer"
                    >
                      Clear
                    </button>
                  </div>
                </div>
                {uploadedBatch.backendResult?.invalid_row_details?.length > 0 && (
                  <div className="mt-2 text-[11px] text-[#DC3545]">
                    Invalid rows:{' '}
                    {uploadedBatch.backendResult.invalid_row_details
                      .map((r) => `Row ${r.row_number} (${r.reason})`)
                      .join('; ')}
                  </div>
                )}
              </div>
            )}
          </Panel>

          <Panel
            title="Complaint Registry & Status Tracking"
            subtitle="Incoming NCRP, 1930 Helpline, and station complaints from database"
            noPadding
          >
            {workspace.loading ? (
              <div className="p-8 text-center text-xs text-[#64748B]">
                Loading complaints from FastAPI database...
              </div>
            ) : workspace.complaintsError ? (
              <div className="p-8 text-center text-xs text-[#991B1B]">
                <p>{workspace.complaintsError}</p>
                <button type="button" onClick={refreshWorkspace} className="mt-2 cp-btn-outline text-xs">
                  Retry
                </button>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                      <th className="py-3 px-4">Complaint ID</th>
                      <th className="py-3 px-3">NCRP Ack No</th>
                      <th className="py-3 px-3">District</th>
                      <th className="py-3 px-3">Category</th>
                      <th className="py-3 px-3">Channel</th>
                      <th className="py-3 px-3">Loss</th>
                      <th className="py-3 px-3">Priority</th>
                      <th className="py-3 px-4">Triage Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                    {filteredComplaints.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="py-8 text-center text-xs text-[#64748B]">
                          No complaints match the current filter criteria.
                        </td>
                      </tr>
                    ) : (
                      filteredComplaints.map((cmp) => (
                        <tr key={cmp.complaintId} className="hover:bg-[#EAF3FF]/50">
                          <td className="py-3 px-4 font-mono font-semibold text-[#1765C5] whitespace-nowrap">
                            {cmp.complaintId}
                          </td>
                          <td className="py-3 px-3 font-mono text-xs text-[#64748B] whitespace-nowrap">
                            {cmp.ncrpAck}
                          </td>
                          <td className="py-3 px-3 text-[#17365D] whitespace-nowrap">
                            {cmp.complainantDistrict}
                          </td>
                          <td className="py-3 px-3 text-[#17365D]">{cmp.category}</td>
                          <td className="py-3 px-3 text-[#64748B] whitespace-nowrap">{cmp.channel}</td>
                          <td className="py-3 px-3 font-medium text-[#17365D] whitespace-nowrap">
                            {cmp.lossAmount}
                          </td>
                          <td className="py-3 px-3 whitespace-nowrap">
                            <RiskDotStatus level={cmp.priority} />
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            <PillBadge variant="blue">{cmp.triageStatus}</PillBadge>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 3: WEBSITE INVESTIGATION */}
      {activeTab === 'websites' && (() => {
        const selectedInspection = selectedWebsite
          ? (workspace.websiteInspections || []).find(
              (item) => item.canonical_domain === selectedWebsite.canonical_domain
            ) || null
          : null;
        const handleControlledInspect = async (targetRaw) => {
          const cleanUrl = (targetRaw || inspectUrlInput || '').trim();
          if (!cleanUrl || isInspectingWebsite) return;
          setIsInspectingWebsite(true);
          setInspectWebsiteError('');
          try {
            const res = await cyberPatrolApi.inspectWebsite({
              target_url: cleanUrl,
              complaint_id: (selectedWebsite?.complaint_codes || [])[0] || undefined,
              case_id: (selectedWebsite?.case_codes || [])[0] || undefined,
              enable_browser_inspection: true,
              enable_domain_lookups: true,
              enable_blacklist_checks: true,
              force_reanalyze: true,
            });
            const matchingDomain = (res.investigated_domains || []).find(
              (d) => !d.is_demo_only
            ) || (res.investigated_domains || [])[0];
            if (matchingDomain) {
              setSelectedWebsite({ ...matchingDomain, analysis_code: res.analysis_code });
            }
            setInspectUrlInput('');
            refreshWorkspace();
          } catch (err) {
            setInspectWebsiteError(err?.message || 'Controlled inspection request failed.');
          } finally {
            setIsInspectingWebsite(false);
          }
        };

        return (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <Panel
            title="Website Investigation & Domain Intelligence"
            subtitle="Controlled sandboxed inspection, DNS/RDAP/TLS attribution, blacklist screening & risk classification"
            icon={Globe}
            className="xl:col-span-7"
            noPadding
          >
            <div className="px-4 py-3 border-b border-[#DCE7F5] bg-[#F8FBFF] flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={inspectUrlInput}
                onChange={(e) => setInspectUrlInput(e.target.value)}
                placeholder="Enter suspect URL to inspect safely (e.g. https://example-domain.tld/login)"
                className="flex-1 min-w-[240px] px-3 py-1.5 text-xs bg-white border border-[#B7D0EC] rounded text-[#17365D] focus:outline-none focus:border-[#1765C5]"
              />
              <button
                type="button"
                disabled={isInspectingWebsite || !inspectUrlInput.trim()}
                onClick={() => handleControlledInspect(inspectUrlInput)}
                className="cp-btn-primary text-xs px-3 py-1.5 disabled:opacity-50 flex items-center gap-1.5"
              >
                <Shield className="w-3.5 h-3.5" />
                {isInspectingWebsite ? 'Inspecting...' : 'Inspect URL'}
              </button>
              {selectedWebsite && !selectedWebsite.is_demo_only && (
                <button
                  type="button"
                  disabled={isInspectingWebsite}
                  onClick={() =>
                    handleControlledInspect(
                      `https://${selectedWebsite.canonical_domain}${(selectedWebsite.observed_paths || [])[0] || '/'}`
                    )
                  }
                  className="cp-btn-outline text-xs px-3 py-1.5 disabled:opacity-50 flex items-center gap-1.5"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isInspectingWebsite ? 'animate-spin' : ''}`} />
                  Inspect Selected Domain
                </button>
              )}
            </div>
            {inspectWebsiteError && (
              <div className="px-4 py-2 bg-[#FEF2F2] border-b border-[#FECACA] text-xs text-[#991B1B]">
                {inspectWebsiteError}
              </div>
            )}
            {workspace.loading ? (
              <div className="p-8 text-center text-xs text-[#64748B]">
                Loading Website Investigation Agent results...
              </div>
            ) : workspace.websitesError ? (
              <div className="p-8 text-center text-xs text-[#991B1B]">
                <p>{workspace.websitesError}</p>
                <button type="button" onClick={refreshWorkspace} className="mt-2 cp-btn-outline text-xs">
                  Retry
                </button>
              </div>
            ) : filteredWebsites.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#64748B]">
                No website investigation results available yet. Open Case Detail and run the Chief Intelligence Orchestrator or submit a URL above.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                      <th className="py-3 px-4">Case(s)</th>
                      <th className="py-3 px-3">Defanged Domain / Category</th>
                      <th className="py-3 px-3">Inspection / Paths</th>
                      <th className="py-3 px-4">Risk Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                    {filteredWebsites.map((w) => {
                      const wKey = w.domain_hash || w.canonical_domain;
                      const isSelected =
                        (selectedWebsite?.domain_hash || selectedWebsite?.canonical_domain) === wKey;
                      const riskScore = w.risk_assessment?.risk_score ?? 0;
                      const riskLevel = w.risk_assessment?.preliminary_risk_level || 'Low';
                      const fraudCategory = w.classification?.website_type || 'Unclassified';
                      const domInsp = (workspace.websiteInspections || []).find(
                        (item) => item.canonical_domain === w.canonical_domain
                      );
                      const inspBadge = domInsp?.inspection_status || w.inspection_summary?.inspection_status;
                      return (
                        <tr
                          key={wKey}
                          onClick={() => setSelectedWebsite(w)}
                          className={`cursor-pointer transition-colors ${
                            isSelected ? 'bg-[#EAF3FF]' : 'hover:bg-[#EAF3FF]/50'
                          }`}
                        >
                          <td className="py-3 px-4 font-mono font-semibold text-[#1765C5] whitespace-nowrap">
                            {(w.case_codes || []).join(', ') || 'Unlinked'}
                          </td>
                          <td className="py-3 px-3 font-mono text-xs text-[#17365D]">
                            <div className="font-semibold">{w.defanged_domain}</div>
                            <div className="text-[11px] text-[#64748B] truncate max-w-[240px]">
                              {fraudCategory}
                            </div>
                          </td>
                          <td className="py-3 px-3 text-xs text-[#64748B]">
                            <div className="font-mono truncate max-w-[160px]">
                              {(w.observed_paths || []).join(', ') || '/'}
                            </div>
                            {inspBadge && (
                              <div className="text-[10.5px] font-semibold text-[#1765C5]">
                                Inspection: {inspBadge}
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            <PillBadge
                              variant={
                                riskLevel === 'Critical' || riskLevel === 'High'
                                  ? 'red'
                                  : riskLevel === 'Medium'
                                  ? 'amber'
                                  : 'green'
                              }
                            >
                              {riskLevel} ({riskScore}/100)
                            </PillBadge>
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
            title="Website Evidence & Intelligence Dossier"
            subtitle={selectedWebsite ? selectedWebsite.defanged_domain : 'Select a target'}
            className="xl:col-span-5"
          >
            {selectedWebsite ? (
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2.5">
                  <div className="cp-panel-compact p-3">
                    <div className="text-[#64748B]">Fraud Classification</div>
                    <div className="font-semibold text-[#17365D] mt-1">
                      {selectedWebsite.classification?.website_type || 'Unknown or insufficient evidence'}
                    </div>
                    {selectedWebsite.classification?.confidence_score != null && (
                      <div className="text-[11px] text-[#64748B] mt-0.5">
                        Confidence: {Math.round(Number(selectedWebsite.classification.confidence_score) * 100)}%
                      </div>
                    )}
                  </div>
                  <div className="cp-panel-compact p-3">
                    <div className="text-[#64748B]">Risk &amp; Verification</div>
                    <div className="font-semibold text-[#17365D] mt-1">
                      {selectedWebsite.risk_assessment?.preliminary_risk_level || 'Low'} (
                      {selectedWebsite.risk_assessment?.risk_score ?? 0}%)
                    </div>
                    <div className="text-[11px] text-[#B45309] mt-0.5">
                      Officer Verification Pending
                    </div>
                  </div>
                </div>

                {/* Controlled Browser Inspection & Screenshot Evidence */}
                <div className="cp-panel-compact p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[#1765C5]">Controlled Inspection &amp; Screenshot</span>
                    <PillBadge
                      variant={
                        selectedInspection?.inspection_status === 'completed'
                          ? 'green'
                          : selectedInspection?.inspection_status === 'blocked' ||
                            selectedInspection?.inspection_status === 'blocked_ssrf' ||
                            selectedInspection?.inspection_status === 'failed' ||
                            selectedInspection?.inspection_status === 'inaccessible' ||
                            selectedInspection?.inspection_status === 'timeout'
                          ? 'red'
                          : 'slate'
                      }
                    >
                      {selectedInspection?.inspection_status ||
                        selectedWebsite.inspection_summary?.inspection_status ||
                        'Not Inspected'}
                    </PillBadge>
                  </div>

                  {selectedInspection || selectedWebsite.inspection_summary ? (
                    <>
                      <div className="grid grid-cols-2 gap-2 text-[11px] text-[#17365D]">
                        <div>
                          <span className="text-[#64748B]">HTTP Status:</span>{' '}
                          {selectedInspection?.http_status_code ??
                            selectedWebsite.inspection_summary?.http_status ??
                            'Unavailable'}
                        </div>
                        <div className="truncate">
                          <span className="text-[#64748B]">Page Title:</span>{' '}
                          {selectedInspection?.page_title ||
                            selectedWebsite.inspection_summary?.page_title ||
                            'Unavailable'}
                        </div>
                      </div>
                      {(selectedInspection?.final_url_defanged ||
                        selectedWebsite.inspection_summary?.final_url_defanged) && (
                        <div className="text-[11px] font-mono text-[#64748B] break-all">
                          Final URL:{' '}
                          {selectedInspection?.final_url_defanged ||
                            selectedWebsite.inspection_summary?.final_url_defanged}
                        </div>
                      )}
                      {(selectedInspection?.dom_signals || selectedWebsite.inspection_summary) && (
                        <div className="flex flex-wrap gap-1.5">
                          {(selectedInspection?.dom_signals?.has_login_form ||
                            selectedWebsite.inspection_summary?.has_login_form) && (
                            <PillBadge variant="amber">Login Form</PillBadge>
                          )}
                          {(selectedInspection?.dom_signals?.has_otp_input ||
                            selectedWebsite.inspection_summary?.has_otp_input) && (
                            <PillBadge variant="red">OTP Prompt</PillBadge>
                          )}
                          {(selectedInspection?.payment_modes || []).length > 0 && (
                            <PillBadge variant="blue">
                              Payment Modes:{' '}
                              {(selectedInspection.payment_modes || [])
                                .map((m) => m.payment_mode || m.mode)
                                .join(', ')}
                            </PillBadge>
                          )}
                        </div>
                      )}

                      {selectedInspection?.screenshot_captured &&
                      selectedInspection?.screenshot_evidence_code ? (
                        <div className="space-y-1.5 pt-1">
                          <img
                            src={cyberPatrolApi.getWebsiteScreenshotUrl(
                              selectedInspection.screenshot_evidence_code
                            )}
                            alt={`Evidence screenshot for ${selectedWebsite.defanged_domain}`}
                            className="w-full max-h-56 object-contain rounded border border-[#B7D0EC] bg-white"
                          />
                          <div className="text-[10.5px] font-mono text-[#64748B] break-all">
                            Evidence: {selectedInspection.screenshot_evidence_code} • SHA-256:{' '}
                            {selectedInspection.screenshot_sha256}
                          </div>
                        </div>
                      ) : (
                        <div className="text-[11px] text-[#991B1B] bg-[#FEF2F2] border border-[#FECACA] rounded p-2">
                          Screenshot not captured:{' '}
                          {selectedInspection?.error_detail ||
                            selectedWebsite.inspection_summary?.failure_reason ||
                            'Run controlled inspection on a reachable public URL to capture verified evidence.'}
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="text-[11px] text-[#64748B]">
                      Controlled inspection has not been executed for this domain yet. Use &quot;Inspect Selected Domain&quot; for authorized inspection.
                    </div>
                  )}
                </div>

                {/* Domain Intelligence: DNS / RDAP / IP-ASN / TLS */}
                {(() => {
                  const di = selectedInspection?.domain_intel || selectedWebsite.passive_intel || {};
                  const rdapVal = di.rdap_whois?.value || {};
                  const asnVal = di.asn_ip?.value || {};
                  const tlsVal = di.tls_ssl?.value || {};
                  const dnsRecs = di.dns?.records || {};
                  return (
                    <div className="cp-panel-compact p-3 space-y-1.5">
                      <div className="font-semibold text-[#17365D]">Domain Intelligence (DNS / RDAP / IP / TLS)</div>
                      <div className="grid grid-cols-2 gap-1.5 text-[11px]">
                        <div>
                          <span className="text-[#64748B]">Registrar:</span>{' '}
                          <span className="text-[#17365D]">
                            {rdapVal.registrar || di.rdap_whois?.status || di.rdap_status || 'Unavailable'}
                          </span>
                        </div>
                        <div>
                          <span className="text-[#64748B]">Created / Status:</span>{' '}
                          <span className="text-[#17365D]">
                            {rdapVal.creation_date
                              ? String(rdapVal.creation_date).slice(0, 10)
                              : di.rdap_whois?.status || di.rdap_status || 'Unavailable'}
                          </span>
                        </div>
                        <div>
                          <span className="text-[#64748B]">Hosting IP / ASN:</span>{' '}
                          <span className="font-mono text-[#17365D]">
                            {asnVal.ip
                              ? `${asnVal.ip} (${asnVal.asn_org || asnVal.network_name || 'ASN'})`
                              : (dnsRecs.A || [])[0] || di.asn_status || 'Unavailable'}
                          </span>
                        </div>
                        <div>
                          <span className="text-[#64748B]">TLS Issuer:</span>{' '}
                          <span className="text-[#17365D]">
                            {tlsVal.issuer || di.tls_ssl?.status || di.tls_status || 'Unavailable'}
                          </span>
                        </div>
                      </div>
                    </div>
                  );
                })()}

                {/* Blacklist Provider Results */}
                <div className="cp-panel-compact p-3 space-y-1.5">
                  <div className="font-semibold text-[#17365D]">Blacklist Provider Screening</div>
                  {(selectedWebsite.blacklist_results || selectedInspection?.blacklist_results || [])
                    .length === 0 ? (
                    <span className="text-[11px] text-[#64748B]">
                      External blacklist adapters not executed yet (passive baseline).
                    </span>
                  ) : (
                    <div className="space-y-1">
                      {(
                        selectedWebsite.blacklist_results ||
                        selectedInspection?.blacklist_results ||
                        []
                      ).map((bl, idx) => (
                        <div key={`${bl.provider_name || bl.provider}-${idx}`} className="flex items-center justify-between text-[11px]">
                          <span className="font-medium text-[#17365D]">{bl.provider_name || bl.provider}</span>
                          <PillBadge
                            variant={
                              bl.is_confirmed_match || bl.match_status === 'Reported'
                                ? 'red'
                                : bl.match_status === 'Clean' || bl.match_status === 'Not Found'
                                ? 'green'
                                : 'slate'
                            }
                          >
                            {bl.match_status || bl.status}
                          </PillBadge>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="cp-panel-compact p-3">
                  <div className="text-[#64748B] mb-1.5">Red Flags &amp; Heuristic URL Patterns</div>
                  {(selectedWebsite.risk_assessment?.red_flags || []).length === 0 &&
                  (selectedWebsite.patterns || []).length === 0 ? (
                    <span className="text-[#64748B]">No structural anomalies or red flags recorded.</span>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {(selectedWebsite.patterns || []).map((p) => (
                        <PillBadge key={p.pattern_code} variant="amber">
                          {p.pattern_name}
                        </PillBadge>
                      ))}
                      {(selectedWebsite.risk_assessment?.red_flags || []).map((rf, i) => (
                        <PillBadge key={`rf-${i}`} variant="red">
                          {rf}
                        </PillBadge>
                      ))}
                    </div>
                  )}
                </div>

                <div className="cp-panel-compact p-3 bg-white border-[#3478D5]">
                  <div className="font-semibold text-[#1765C5] mb-1">
                    Investigation Assessment &amp; Limitations
                  </div>
                  <p className="text-[#17365D] leading-relaxed">
                    {selectedWebsite.risk_assessment?.explanation ||
                      'Heuristic structural indicators do not confirm maliciousness without external verification.'}
                  </p>
                  <p className="text-[11px] text-[#64748B] mt-1">
                    Linked Complaints: {(selectedWebsite.complaint_codes || []).join(', ') || 'None'}
                  </p>
                </div>
              </div>
            ) : (
              <div className="text-xs text-[#64748B]">
                Select a domain from the left table or submit a URL above for controlled inspection.
              </div>
            )}
          </Panel>
        </div>
        );
      })()}

      {/* TAB 4: INDICATOR EXPLORER */}
      {activeTab === 'indicators' && (
        <Panel
          title="Indicator Explorer (IOCs)"
          subtitle="Persisted phone numbers, emails, UPI IDs, bank accounts, URLs, domains & transaction references"
          noPadding
        >
          {workspace.loading ? (
            <div className="p-8 text-center text-xs text-[#64748B]">
              Loading extracted indicators from database...
            </div>
          ) : workspace.indicatorsError ? (
            <div className="p-8 text-center text-xs text-[#991B1B]">
              <p>{workspace.indicatorsError}</p>
              <button type="button" onClick={refreshWorkspace} className="mt-2 cp-btn-outline text-xs">
                Retry
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#B7D0EC] bg-[#EDF5FD] text-[11.5px] font-semibold text-[#17365D] uppercase">
                    <th className="py-3 px-4">ID</th>
                    <th className="py-3 px-3">Case</th>
                    <th className="py-3 px-3">Type</th>
                    <th className="py-3 px-3">Indicator Value</th>
                    <th className="py-3 px-3">Relationship Context</th>
                    <th className="py-3 px-3">Confidence</th>
                    <th className="py-3 px-4">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EAF3FF] text-[12.5px] bg-white">
                  {filteredIndicators.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-xs text-[#64748B]">
                        No extracted indicators match the active filter.
                      </td>
                    </tr>
                  ) : (
                    filteredIndicators.map((ind) => (
                      <tr key={ind.indicator_code} className="hover:bg-[#EAF3FF]/50">
                        <td className="py-3 px-4 font-mono text-xs text-[#64748B] whitespace-nowrap">
                          {ind.indicator_code}
                        </td>
                        <td className="py-3 px-3 font-mono font-semibold text-[#1765C5] whitespace-nowrap">
                          {caseCodeById[ind.case_id] || `Case #${ind.case_id}`}
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap">
                          <PillBadge variant="slate">{ind.indicator_type}</PillBadge>
                        </td>
                        <td className="py-3 px-3 font-mono text-xs text-[#17365D]">
                          <div className="flex items-center gap-2">
                            <span>{ind.indicator_value}</span>
                            <button
                              type="button"
                              onClick={() => copyValue(ind.indicator_code, ind.indicator_value)}
                              className="p-1 rounded hover:bg-[#EAF3FF] text-[#64748B] hover:text-[#1765C5] cursor-pointer"
                              title="Copy indicator"
                            >
                              {copiedId === ind.indicator_code ? (
                                <CheckCircle2 className="w-3.5 h-3.5 text-[#198754]" />
                              ) : (
                                <ClipboardCopy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </td>
                        <td className="py-3 px-3 text-xs text-[#64748B]">{ind.relationship_note}</td>
                        <td className="py-3 px-3 font-semibold text-[#17365D]">{ind.confidence_label}</td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <PillBadge
                            variant={
                              ind.status === 'Blacklisted'
                                ? 'red'
                                : ind.status === 'Flagged' || ind.confidence_label === 'Demo Record'
                                ? 'amber'
                                : 'blue'
                            }
                          >
                            {ind.status}
                          </PillBadge>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 5: COMPLAINT CORRELATION NETWORK */}
      {activeTab === 'network' && <CorrelationNetworkGraph />}

      {/* TAB 6: CASE DETAIL INTELLIGENCE VIEW */}
      {activeTab === 'detail' && (
        <CaseDetailIntelligenceView
          cases={workspace.cases}
          selectedCaseCode={selectedCaseCode}
          onSelectCaseCode={(code) => {
            setSelectedCaseCode(code);
            const next = new URLSearchParams(searchParams);
            next.set('tab', 'detail');
            next.set('case', code);
            setSearchParams(next);
          }}
          orchestratorRuns={workspace.orchestratorRuns}
          reports={workspace.reports}
          onRefreshWorkspace={refreshWorkspace}
        />
      )}

      {/* TAB 7: AI INVESTIGATION PIPELINE */}
      {activeTab === 'pipeline' && (
        <InvestigationPipelineTab
          cases={workspace.cases}
          orchestratorRuns={workspace.orchestratorRuns}
          loadingRuns={workspace.loading}
          runsError={workspace.runsError}
          onRefreshRuns={refreshWorkspace}
        />
      )}

      {/* TAB 8: OFFICER COMMAND CENTER */}
      {activeTab === 'command' && (
        <OfficerCommandCenterTab
          cases={workspace.cases}
          orchestratorRuns={workspace.orchestratorRuns}
          reports={workspace.reports}
          loading={workspace.loading}
          error={workspace.casesError}
          onRefresh={refreshWorkspace}
          onOpenCase={openCaseDetail}
        />
      )}

      {/* Register Complaint Modal */}
      <Modal
        isOpen={showNewComplaintModal}
        onClose={() => setShowNewComplaintModal(false)}
        title="Register Cybercrime Complaint"
        subtitle="Saves complaint record directly to FastAPI SQLite backend (sensitive fields automatically masked)"
      >
        <form onSubmit={handleCreateComplaint} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block font-medium text-[#17365D] mb-1">
                NCRP Acknowledgement Number
              </label>
              <input
                type="text"
                value={newComplaint.ncrpAck}
                onChange={(e) => setNewComplaint((p) => ({ ...p, ncrpAck: e.target.value }))}
                placeholder="e.g., 32904260011900"
                className="cp-input w-full h-9 px-3"
              />
            </div>
            <div>
              <label className="block font-medium text-[#17365D] mb-1">District</label>
              <select
                value={newComplaint.district}
                onChange={(e) => setNewComplaint((p) => ({ ...p, district: e.target.value }))}
                className="cp-input w-full h-9 px-3"
              >
                <option>Chennai</option>
                <option>Coimbatore</option>
                <option>Madurai</option>
                <option>Tiruchirappalli</option>
                <option>Salem</option>
                <option>Tirunelveli</option>
                <option>Vellore</option>
                <option>Erode</option>
              </select>
            </div>
            <div>
              <label className="block font-medium text-[#17365D] mb-1">Category</label>
              <select
                value={newComplaint.category}
                onChange={(e) => setNewComplaint((p) => ({ ...p, category: e.target.value }))}
                className="cp-input w-full h-9 px-3"
              >
                <option>UPI Fraud</option>
                <option>OTP Fraud</option>
                <option>Investment Scams</option>
                <option>Loan App Scams</option>
                <option>QR Code Fraud</option>
                <option>Online Shopping Fraud</option>
                <option>Job Fraud</option>
                <option>Social Media Fraud</option>
                <option>Cryptocurrency Scams</option>
                <option>Cyber Bullying</option>
              </select>
            </div>
            <div>
              <label className="block font-medium text-[#17365D] mb-1">Reported Loss</label>
              <input
                type="text"
                required
                value={newComplaint.lossAmount}
                onChange={(e) => setNewComplaint((p) => ({ ...p, lossAmount: e.target.value }))}
                placeholder="e.g., 125000"
                className="cp-input w-full h-9 px-3"
              />
            </div>
            <div>
              <label className="block font-medium text-[#17365D] mb-1">Intake Channel</label>
              <select
                value={newComplaint.channel}
                onChange={(e) => setNewComplaint((p) => ({ ...p, channel: e.target.value }))}
                className="cp-input w-full h-9 px-3"
              >
                <option>NCRP Portal</option>
                <option>1930 Helpline</option>
                <option>Station Walk-in</option>
              </select>
            </div>
            <div>
              <label className="block font-medium text-[#17365D] mb-1">Priority</label>
              <select
                value={newComplaint.priority}
                onChange={(e) => setNewComplaint((p) => ({ ...p, priority: e.target.value }))}
                className="cp-input w-full h-9 px-3"
              >
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
          </div>

          {complaintFormError && (
            <p className="text-xs font-medium text-[#DC3545]">{complaintFormError}</p>
          )}
          <div className="flex justify-end gap-2 pt-3 border-t border-[#B7D0EC]">
            <button
              type="button"
              onClick={() => setShowNewComplaintModal(false)}
              className="cp-btn-outline"
            >
              Cancel
            </button>
            <button type="submit" disabled={isSubmittingComplaint} className="cp-btn-primary">
              {isSubmittingComplaint ? 'Saving...' : 'Save Complaint'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
