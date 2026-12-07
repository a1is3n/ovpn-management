import React, { useState } from 'react';
import Sidebar from './Sidebar';
import FirewallBanner from './FirewallBanner';
import { Menu, Activity } from 'lucide-react';
import { BRAND } from '../brand';

interface LayoutProps {
  children: React.ReactNode;
  currentView: string;
  onViewChange: (view: string) => void;
  role: 'admin' | 'peer';
}

const Layout: React.FC<LayoutProps> = ({ children, currentView, onViewChange, role }) => {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const handleNavChange = (view: string) => {
    onViewChange(view);
    setSidebarOpen(false);
  };

  return (
    <div className="app-container">
      {/* Mobile top bar */}
      <header className="mobile-topbar">
        <button className="hamburger-btn" onClick={() => setSidebarOpen(true)} aria-label="Menüyü aç">
          <Menu size={22} />
        </button>
        <div className="logo-container">
          <div className="logo-icon" style={{ width: 30, height: 30 }}>
            <Activity size={16} className="stroke-[2.5]" />
          </div>
          <span className="logo-text" style={{ fontSize: '1.1rem' }}>{BRAND}</span>
        </div>
      </header>

      {/* Overlay behind drawer */}
      {sidebarOpen && (
        <div className="sidebar-overlay" onClick={() => setSidebarOpen(false)} />
      )}

      <Sidebar
        currentView={currentView}
        onViewChange={handleNavChange}
        role={role}
        isOpen={sidebarOpen}
      />
      <main className="main-content">
        {role === 'admin' && <FirewallBanner />}
        {children}
      </main>
    </div>
  );
};

export default Layout;
