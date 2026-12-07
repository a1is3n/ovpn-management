import React, { useState, useEffect, Suspense } from 'react';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { RefreshCw } from 'lucide-react';
import { BRAND } from './brand';

const AdminLogin          = React.lazy(() => import('./pages/AdminLogin'));
const AdminForgotPassword = React.lazy(() => import('./pages/AdminForgotPassword'));
const AdminResetPassword  = React.lazy(() => import('./pages/AdminResetPassword'));
const TotpRequired        = React.lazy(() => import('./pages/TotpRequired'));
const Dashboard           = React.lazy(() => import('./pages/Dashboard'));
const Users               = React.lazy(() => import('./pages/Users'));
const Groups              = React.lazy(() => import('./pages/Groups'));
const Logs                = React.lazy(() => import('./pages/Logs'));
const UserLogin           = React.lazy(() => import('./pages/UserLogin'));
const UserPortal          = React.lazy(() => import('./pages/UserPortal'));
const Settings            = React.lazy(() => import('./pages/Settings'));
const PortalResetPasscode = React.lazy(() => import('./pages/PortalResetPasscode'));

const PageFallback = () => (
  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', backgroundColor: 'var(--bg-main)' }}>
    <RefreshCw className="animate-spin" size={28} style={{ color: 'var(--accent)' }} />
  </div>
);

const RootRouter: React.FC = () => {
  const { admin, isAdminAuthenticated, isPeerAuthenticated, isLoading } = useAuth();

  // Normalize a trailing slash (/admin/ → /admin, /portal/ → /portal) so the
  // exact-match routing below doesn't fall through to the "redirecting" fallback
  // and hang forever. Root "/" is left untouched.
  const rawPathname = window.location.pathname;
  const pathname = rawPathname.length > 1 ? rawPathname.replace(/\/+$/, '') : rawPathname;

  // Initialise from URL query param — lazy so no effect needed
  const [currentView, setCurrentView] = useState<string>(
    () => new URLSearchParams(window.location.search).get('view') ?? 'dashboard'
  );

  // Dynamic page title
  useEffect(() => {
    if (pathname.startsWith('/admin')) {
      const viewTitles: Record<string, string> = {
        dashboard: `${BRAND} — Dashboard`,
        users:     `${BRAND} — Kullanıcılar`,
        groups:    `${BRAND} — Gruplar & ACL`,
        logs:      `${BRAND} — Sistem Günlükleri`,
        settings:  `${BRAND} — Sistem Ayarları`,
      };
      document.title = viewTitles[currentView] ?? `${BRAND} Management`;
    } else if (pathname.startsWith('/portal')) {
      document.title = `${BRAND} — VPN Portal`;
    } else {
      document.title = BRAND;
    }
  }, [pathname, currentView]);

  // All navigation redirects — must be before any conditional returns
  useEffect(() => {
    if (isLoading) return;
    if (pathname === '/admin/login' && isAdminAuthenticated) {
      window.location.href = '/admin';
    } else if (pathname === '/admin' && !isAdminAuthenticated) {
      window.location.href = '/admin/login';
    } else if (pathname === '/portal/login' && isPeerAuthenticated) {
      window.location.href = '/portal';
    } else if (pathname === '/portal' && !isPeerAuthenticated) {
      window.location.href = '/portal/login';
    } else if (pathname === '/' || pathname === '') {
      window.location.href = '/portal/login';
    } else {
      // Unknown path — without this branch the user is stuck forever on the
      // "Sayfa Yönlendiriliyor..." fallback below.
      const known = ['/admin', '/admin/login', '/admin/forgot-password', '/admin/reset-password', '/portal', '/portal/login', '/portal/reset-passcode'];
      if (!known.includes(pathname)) {
        window.location.href = pathname.startsWith('/admin') ? '/admin/login' : '/portal/login';
      }
    }
  }, [isLoading, pathname, isAdminAuthenticated, isPeerAuthenticated]);

  // Display loading spinner while checking cookies/local sessions
  if (isLoading) {
    return (
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        minHeight: '100vh',
        backgroundColor: 'var(--bg-main)',
        color: 'var(--text-primary)',
      }}>
        <div style={{ textAlign: 'center' }}>
          <RefreshCw className="animate-spin text-accent" size={38} style={{ marginBottom: '1.25rem' }} />
          <p style={{ color: 'var(--text-secondary)' }}>{BRAND} güvenli oturumu doğrulanıyor...</p>
        </div>
      </div>
    );
  }

  const handleViewChange = (view: string) => {
    setCurrentView(view);
    const newurl = `${window.location.protocol}//${window.location.host}${window.location.pathname}?view=${view}`;
    window.history.pushState({ path: newurl }, '', newurl);
  };

  // --- ROUTING ---

  if (pathname === '/admin/forgot-password') return <AdminForgotPassword />;
  if (pathname === '/admin/reset-password')   return <AdminResetPassword />;

  if (pathname === '/admin/login') {
    if (isAdminAuthenticated) return null; // redirect handled by effect above
    return <AdminLogin />;
  }

  if (pathname === '/admin') {
    if (!isAdminAuthenticated) return null; // redirect handled by effect above

    // Force 2FA setup if not yet enabled
    if (!admin?.totp_enabled) return <TotpRequired />;

    switch (currentView) {
      case 'users':    return <Users    currentView={currentView} onViewChange={handleViewChange} />;
      case 'groups':   return <Groups   currentView={currentView} onViewChange={handleViewChange} />;
      case 'logs':     return <Logs     currentView={currentView} onViewChange={handleViewChange} />;
      case 'settings': return <Settings currentView={currentView} onViewChange={handleViewChange} />;
      case 'dashboard':
      default:         return <Dashboard currentView={currentView} onViewChange={handleViewChange} />;
    }
  }

  if (pathname === '/portal/reset-passcode') return <PortalResetPasscode />;

  if (pathname === '/portal/login') {
    if (isPeerAuthenticated) return null; // redirect handled by effect above
    return <UserLogin />;
  }

  if (pathname === '/portal') {
    if (!isPeerAuthenticated) return null; // redirect handled by effect above
    return <UserPortal />;
  }

  // Fallback — effect above handles the actual redirect
  return (
    <div style={{ padding: '3rem', textAlign: 'center', color: 'var(--text-muted)' }}>
      Sayfa Yönlendiriliyor...
    </div>
  );
};

const App: React.FC = () => (
  <AuthProvider>
    <Suspense fallback={<PageFallback />}>
      <RootRouter />
    </Suspense>
  </AuthProvider>
);

export default App;
