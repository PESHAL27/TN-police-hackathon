import React, { useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { Header } from './Header';

const ROUTE_TITLES = {
  '/': 'Command Dashboard',
  '/investigations': 'Investigations',
  '/intelligence': 'Intelligence & Analytics',
  '/reports': 'Reports & Legal Notices',
  '/settings': 'System Settings',
};

export function AppLayout() {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const location = useLocation();
  const sectionTitle = ROUTE_TITLES[location.pathname] || 'Command Dashboard';

  return (
    <div className="min-h-screen flex bg-[#EDF3FA] text-[#17365D]">
      <div className="relative z-40">
        <Sidebar
          isOpenMobile={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
          collapsed={sidebarCollapsed}
          onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        />
      </div>
      <div className="cyber-workspace-bg flex-1 flex flex-col min-w-0">
        <Header
          sectionTitle={sectionTitle}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
        />
        <main className="relative z-10 flex-1 px-4 sm:px-6 py-5 max-w-[1560px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
