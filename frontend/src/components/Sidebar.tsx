import React from 'react';
import {
  LayoutDashboard,
  Users,
  ShieldAlert,
  Laptop,
  LogOut,
  Activity,
  Settings,
  ScrollText
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { BRAND } from '../brand';

interface SidebarProps {
  currentView: string;
  onViewChange: (view: string) => void;
  role: 'admin' | 'peer';
  isOpen?: boolean;
}

const Sidebar: React.FC<SidebarProps> = ({ currentView, onViewChange, role, isOpen }) => {
  const { admin, peer, adminLogout, peerLogout } = useAuth();

  const handleLogout = () => {
    if (role === 'admin') {
      adminLogout();
      window.location.href = '/admin/login';
    } else {
      peerLogout();
      window.location.href = '/portal/login';
    }
  };

  const name = role === 'admin' ? admin?.username : peer?.email;

  return (
    <aside className={`sidebar${isOpen ? ' is-open' : ''}`}>
      <div className="logo-container">
        <div className="logo-icon">
          <Activity size={20} className="stroke-[2.5]" />
        </div>
        <span className="logo-text">{BRAND}</span>
      </div>

      <nav style={{ flex: 1 }}>
        <ul className="nav-links">
          {role === 'admin' ? (
            <>
              <li>
                <div
                  className={`nav-item ${currentView === 'dashboard' ? 'active' : ''}`}
                  onClick={() => onViewChange('dashboard')}
                >
                  <LayoutDashboard className="nav-item-icon" />
                  <span>Dashboard</span>
                </div>
              </li>
              <li>
                <div
                  className={`nav-item ${currentView === 'users' ? 'active' : ''}`}
                  onClick={() => onViewChange('users')}
                >
                  <Users className="nav-item-icon" />
                  <span>Kullanıcılar</span>
                </div>
              </li>
              <li>
                <div
                  className={`nav-item ${currentView === 'groups' ? 'active' : ''}`}
                  onClick={() => onViewChange('groups')}
                >
                  <ShieldAlert className="nav-item-icon" />
                  <span>Groups & ACL</span>
                </div>
              </li>
              <li>
                <div
                  className={`nav-item ${currentView === 'logs' ? 'active' : ''}`}
                  onClick={() => onViewChange('logs')}
                >
                  <ScrollText className="nav-item-icon" />
                  <span>Sistem Günlükleri</span>
                </div>
              </li>
              <li>
                <div
                  className={`nav-item ${currentView === 'settings' ? 'active' : ''}`}
                  onClick={() => onViewChange('settings')}
                >
                  <Settings className="nav-item-icon" />
                  <span>Sistem Ayarları</span>
                </div>
              </li>
            </>
          ) : (
            <li>
              <div
                className={`nav-item ${currentView === 'portal' ? 'active' : ''}`}
                onClick={() => onViewChange('portal')}
              >
                <Laptop className="nav-item-icon" />
                <span>My Connection</span>
              </div>
            </li>
          )}
        </ul>
      </nav>

      <div className="sidebar-footer">
        <div className="user-info">
          <div className="user-avatar">
            {name ? name.substring(0, 2).toUpperCase() : 'U'}
          </div>
          <div>
            <div className="user-name">{name || 'User'}</div>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
              {role === 'admin' ? 'Administrator' : 'VPN Peer'}
            </span>
          </div>
        </div>
        <button className="logout-btn" onClick={handleLogout} title="Logout">
          <LogOut size={20} />
        </button>
      </div>
    </aside>
  );
};

export default Sidebar;
