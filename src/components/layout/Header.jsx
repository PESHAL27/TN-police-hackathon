import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ChevronDown,
  Clock,
  Menu,
  Search,
  ServerCog,
  ShieldCheck,
  X,
} from 'lucide-react';
import { cyberPatrolApi } from '../../services/apiClient';
import { useBackendStatus } from '../../services/useBackendStatus';

export function Header({ sectionTitle, onOpenMobileMenu }) {
  const navigate = useNavigate();
  const backendStatus = useBackendStatus();
  const [searchQuery, setSearchQuery] = useState('');
  const [showSearchDropdown, setShowSearchDropdown] = useState(false);
  const [showProfileMenu, setShowProfileMenu] = useState(false);
  const [now, setNow] = useState(new Date());

  const [liveIndex, setLiveIndex] = useState({
    loaded: false,
    loading: false,
    cases: [],
    complaints: [],
    indicators: [],
  });

  const searchRef = useRef(null);
  const profileRef = useRef(null);

  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 30000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const handleClickOutside = (e) => {
      if (searchRef.current && !searchRef.current.contains(e.target)) setShowSearchDropdown(false);
      if (profileRef.current && !profileRef.current.contains(e.target)) setShowProfileMenu(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const ensureSearchIndexLoaded = () => {
    if (liveIndex.loaded || liveIndex.loading) return;
    setLiveIndex((prev) => ({ ...prev, loading: true }));
    Promise.allSettled([
      cyberPatrolApi.listInvestigations('?limit=100'),
      cyberPatrolApi.listComplaints('?limit=100'),
      cyberPatrolApi.listIndicators(),
    ]).then(([casesRes, cmpRes, indRes]) => {
      setLiveIndex({
        loaded: true,
        loading: false,
        cases: casesRes.status === 'fulfilled' && Array.isArray(casesRes.value) ? casesRes.value : [],
        complaints: cmpRes.status === 'fulfilled' && Array.isArray(cmpRes.value) ? cmpRes.value : [],
        indicators: indRes.status === 'fulfilled' && Array.isArray(indRes.value) ? indRes.value : [],
      });
    });
  };

  const formattedDateTime = useMemo(() => {
    return now.toLocaleString('en-IN', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
  }, [now]);

  const searchResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];

    const matchedCases = liveIndex.cases
      .filter(
        (c) =>
          String(c.case_code || '').toLowerCase().includes(q) ||
          String(c.category || '').toLowerCase().includes(q) ||
          String(c.district || '').toLowerCase().includes(q) ||
          String(c.ncrp_ref || '').toLowerCase().includes(q)
      )
      .map((c) => ({
        kind: 'Case',
        title: `${c.case_code} — ${c.category}`,
        subtitle: `${c.district} • Risk ${c.risk_score}/100 (${c.risk_level})`,
        to: `/investigations?tab=detail&case=${c.case_code}`,
      }));

    const matchedComplaints = liveIndex.complaints
      .filter(
        (c) =>
          String(c.complaint_code || '').toLowerCase().includes(q) ||
          String(c.ncrp_ack_no || '').toLowerCase().includes(q) ||
          String(c.district || '').toLowerCase().includes(q) ||
          String(c.category || '').toLowerCase().includes(q)
      )
      .map((c) => ({
        kind: 'Complaint',
        title: `${c.complaint_code} — ${c.category}`,
        subtitle: `${c.district} • NCRP ${c.ncrp_ack_no}`,
        to: `/investigations?tab=complaints&case=${c.complaint_code}`,
      }));

    const matchedIndicators = liveIndex.indicators
      .filter(
        (i) =>
          String(i.indicator_value || '').toLowerCase().includes(q) ||
          String(i.indicator_type || '').toLowerCase().includes(q) ||
          String(i.indicator_code || '').toLowerCase().includes(q)
      )
      .map((i) => ({
        kind: i.indicator_type,
        title: i.indicator_value,
        subtitle: `${i.indicator_code} • ${i.status}`,
        to: '/intelligence?tab=feed',
      }));

    return [...matchedCases, ...matchedComplaints, ...matchedIndicators].slice(0, 8);
  }, [searchQuery, liveIndex]);

  return (
    <header className="bg-white border-b border-[#3478D5]/40 px-4 sm:px-6 py-2.5 sticky top-0 z-30 shadow-[0_1px_6px_rgba(16,43,82,0.04)]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        {/* Left: Mobile Trigger + Title + Global Live Search */}
        <div className="flex items-center gap-3 flex-1 min-w-0">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            className="p-2 rounded-lg text-[#17365D] hover:bg-[#EAF3FF] lg:hidden"
            aria-label="Open navigation menu"
          >
            <Menu className="w-5 h-5" />
          </button>

          <div className="hidden xl:block pr-3 border-r border-[#B7D0EC] shrink-0">
            <div className="text-[11px] font-bold tracking-wider text-[#1765C5] uppercase">
              CYBER PATROL AI • {sectionTitle}
            </div>
            <div className="text-[11px] text-[#64748B] truncate">
              Tamil Nadu Police Cyber Crime Intelligence Platform
            </div>
          </div>

          {/* Global Live Search */}
          <div ref={searchRef} className="relative flex-1 max-w-md min-w-[180px]">
            <div className="relative flex items-center">
              <Search className="w-4 h-4 text-[#64748B] absolute left-3 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onFocus={() => {
                  ensureSearchIndexLoaded();
                  setShowSearchDropdown(true);
                }}
                onChange={(e) => {
                  ensureSearchIndexLoaded();
                  setSearchQuery(e.target.value);
                  setShowSearchDropdown(true);
                }}
                placeholder="Search live cases, complaints, or indicators..."
                className="cp-input w-full h-9 pl-9 pr-8 text-[13px]"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  className="absolute right-2.5 text-[#64748B] hover:text-[#17365D] cursor-pointer"
                  aria-label="Clear search"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            {showSearchDropdown && searchQuery.trim().length > 0 && (
              <div className="absolute left-0 right-0 mt-1.5 bg-white border border-[#3478D5] rounded-[12px] shadow-xl overflow-hidden z-40">
                <div className="px-3 py-1.5 bg-[#EAF3FF] border-b border-[#B7D0EC] flex items-center justify-between">
                  <span className="text-[11px] font-semibold text-[#64748B]">
                    Live Database Search
                  </span>
                  <span className="text-[11px] text-[#1765C5] font-semibold">
                    {liveIndex.loading ? 'Loading...' : `${searchResults.length} found`}
                  </span>
                </div>
                {searchResults.length === 0 ? (
                  <div className="px-4 py-4 text-xs text-[#64748B] text-center">
                    No matching cases, complaints, or indicators for "{searchQuery}".
                  </div>
                ) : (
                  <ul className="divide-y divide-[#EAF3FF] max-h-72 overflow-y-auto">
                    {searchResults.map((item, idx) => (
                      <li key={`${item.kind}-${idx}`}>
                        <button
                          type="button"
                          onClick={() => {
                            setShowSearchDropdown(false);
                            navigate(item.to);
                          }}
                          className="w-full text-left px-3.5 py-2.5 hover:bg-[#EDF5FD] flex items-center justify-between gap-2 transition cursor-pointer"
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-semibold text-[#17365D] truncate">
                              {item.title}
                            </div>
                            <div className="text-[11px] text-[#64748B] truncate">
                              {item.subtitle}
                            </div>
                          </div>
                          <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-[#EAF3FF] text-[#1765C5] border border-[#3478D5]/40 shrink-0">
                            {item.kind}
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Right: Live Backend Status, IST Clock & Duty Unit Menu */}
        <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
          <div
            className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#EAF3FF] border border-[#3478D5]/50 text-[11px] font-medium text-[#64748B]"
            title={
              backendStatus.connected
                ? 'Connected to FastAPI backend health endpoint'
                : 'Unable to reach FastAPI backend health endpoint'
            }
          >
            <Activity
              className={`w-3.5 h-3.5 ${
                backendStatus.connected ? 'text-[#198754]' : 'text-[#DC3545]'
              }`}
            />
            <span>Backend:</span>
            <span className="text-[#17365D] font-semibold">
              {backendStatus.loading
                ? 'Checking...'
                : backendStatus.connected
                ? 'FastAPI Live'
                : 'Offline'}
            </span>
          </div>

          <div className="hidden 2xl:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#EDF3FA] border border-[#3478D5]/50 text-[11px] font-mono text-[#17365D]">
            <Clock className="w-3.5 h-3.5 text-[#1765C5]" />
            <span>{formattedDateTime} IST</span>
          </div>

          <div ref={profileRef} className="relative">
            <button
              type="button"
              onClick={() => setShowProfileMenu((prev) => !prev)}
              className="flex items-center gap-2 pl-1.5 pr-2 py-1 rounded-[10px] hover:bg-[#EAF3FF] border border-transparent hover:border-[#3478D5]/50 transition cursor-pointer"
            >
              <div className="w-8 h-8 rounded-full bg-[#102B52] text-white text-xs font-bold flex items-center justify-center shrink-0">
                TN
              </div>
              <div className="hidden sm:block text-left leading-tight">
                <div className="text-[12.5px] font-semibold text-[#17365D]">
                  Cyber Crime Wing
                </div>
                <div className="text-[10.5px] font-medium text-[#64748B]">
                  Authorised Analyst
                </div>
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-[#64748B] hidden sm:block" />
            </button>

            {showProfileMenu && (
              <div className="absolute right-0 mt-2 w-60 bg-white border border-[#3478D5] rounded-[12px] shadow-xl overflow-hidden z-40">
                <div className="px-4 py-3 bg-[#EAF3FF] border-b border-[#B7D0EC]">
                  <div className="text-xs font-semibold text-[#17365D]">
                    Tamil Nadu Police Cyber Cell
                  </div>
                  <div className="text-[11px] text-[#64748B] mt-0.5">
                    Human-in-the-Loop Verification Workspace
                  </div>
                </div>
                <div className="p-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      setShowProfileMenu(false);
                      navigate('/investigations?tab=command');
                    }}
                    className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-[#17365D] hover:bg-[#EAF3FF] cursor-pointer"
                  >
                    <ShieldCheck className="w-4 h-4 text-[#1765C5]" />
                    Officer Command Center
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setShowProfileMenu(false);
                      navigate('/settings');
                    }}
                    className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-[#17365D] hover:bg-[#EAF3FF] cursor-pointer"
                  >
                    <ServerCog className="w-4 h-4 text-[#1765C5]" />
                    System Configuration
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}
