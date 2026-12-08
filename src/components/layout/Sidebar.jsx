import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  ChevronLeft,
  ChevronRight,
  FileText,
  FolderSearch,
  LayoutDashboard,
  Radar,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import { API_CONFIG } from '../../services/apiClient';
import { useBackendStatus } from '../../services/useBackendStatus';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/investigations', label: 'Investigations', icon: FolderSearch },
  { to: '/intelligence', label: 'Intelligence', icon: Radar },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function Sidebar({ isOpenMobile, onCloseMobile, collapsed, onToggleCollapse }) {
  const backendStatus = useBackendStatus();

  const renderSidebar = (isCollapsed) => (
    <aside
      className={`${
        isCollapsed ? 'w-[74px]' : 'w-[232px]'
      } h-full bg-[#102B52] text-white flex flex-col justify-between select-none transition-all duration-200 shrink-0`}
    >
      {/* Top Text-Based Branding + ONLY 5 Primary Items */}
      <div>
        <div
          className={`px-4 pt-4 pb-5 border-b border-white/10 flex items-center ${
            isCollapsed ? 'justify-center' : 'justify-between'
          }`}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-white/10 border border-white/20 flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4 text-white" />
            </div>
            {!isCollapsed && (
              <div className="leading-tight min-w-0">
                <div className="text-[13px] font-bold tracking-wider text-white uppercase truncate">
                  CYBER PATROL AI
                </div>
                <div className="text-[10.5px] font-medium text-[#BFD4F2] mt-0.5 truncate">
                  Tamil Nadu Police
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={onCloseMobile}
            className="lg:hidden p-1 rounded-md text-[#BFD4F2] hover:text-white hover:bg-white/10"
            aria-label="Close navigation menu"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* ONLY 5 PRIMARY SIDEBAR ITEMS */}
        <nav className="px-2.5 pt-4 space-y-1.5" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={onCloseMobile}
                title={isCollapsed ? item.label : undefined}
                className={({ isActive }) =>
                  `flex items-center ${
                    isCollapsed ? 'justify-center px-2' : 'gap-3 px-3.5'
                  } py-2.5 rounded-[10px] text-[13.5px] font-medium transition-colors ${
                    isActive
                      ? 'bg-[#1765C5] text-white shadow-sm'
                      : 'text-[#DCE8F8] hover:bg-white/10 hover:text-white'
                  }`
                }
              >
                <Icon className="w-[18px] h-[18px] shrink-0 text-white" />
                {!isCollapsed && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>
      </div>

      {/* Bottom Connectivity Indicator & Collapse Control */}
      <div className="p-3 space-y-2.5">
        {!isCollapsed ? (
          <div className="bg-[#0B2040] border border-[#2A5388] rounded-[10px] px-3 py-2.5">
            <div className="flex items-center gap-2">
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  backendStatus.connected ? 'bg-[#198754]' : 'bg-[#F59E0B]'
                }`}
              />
              <span className="text-[11.5px] font-semibold text-white">
                {backendStatus.connected ? 'Backend: Online' : 'Backend: Offline'}
              </span>
              <span className="ml-auto text-[10px] font-semibold px-1.5 py-0.5 rounded bg-white/10 text-[#BFD4F2]">
                {backendStatus.connected ? 'API' : 'OFFLINE'}
              </span>
            </div>
            <div className="mt-1.5 flex items-center justify-between text-[11px] text-[#BFD4F2] pl-4">
              <span>{backendStatus.databaseConnected ? 'SQLite Connected' : 'FastAPI Ready'}</span>
              <span className="font-mono text-white">{API_CONFIG.appVersion}</span>
            </div>
          </div>
        ) : (
          <div
            className="flex justify-center py-2 bg-[#0B2040] border border-[#2A5388] rounded-[10px]"
            title={backendStatus.connected ? 'Backend: Online' : 'Backend: Offline'}
          >
            <span
              className={`w-2.5 h-2.5 rounded-full ${
                backendStatus.connected ? 'bg-[#198754]' : 'bg-[#F59E0B]'
              }`}
            />
          </div>
        )}

        <button
          type="button"
          onClick={onToggleCollapse}
          className="hidden lg:flex w-full items-center justify-center gap-1.5 py-1.5 rounded-[8px] border border-white/15 bg-white/5 hover:bg-white/10 text-[11.5px] font-medium text-[#DCE8F8] hover:text-white transition cursor-pointer"
          title={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {isCollapsed ? (
            <ChevronRight className="w-4 h-4" />
          ) : (
            <>
              <ChevronLeft className="w-3.5 h-3.5" />
              <span>Collapse Menu</span>
            </>
          )}
        </button>
      </div>
    </aside>
  );

  return (
    <>
      <div className="hidden lg:block h-screen sticky top-0 shrink-0">
        {renderSidebar(collapsed)}
      </div>

      {isOpenMobile && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-[#17365D]/45"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{renderSidebar(false)}</div>
        </div>
      )}
    </>
  );
}
