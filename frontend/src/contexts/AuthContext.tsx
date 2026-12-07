import React, { createContext, useContext, useState, useEffect } from 'react';
import axios from 'axios';
import client from '../api/client';

const isAuthRejection = (err: unknown): boolean =>
  axios.isAxiosError(err) && err.response?.status === 401;

interface AdminUser {
  id: number;
  username: string;
  role: 'master' | 'admin';
  email: string | null;
  totp_enabled: boolean;
  is_active: boolean;
}

interface PeerUser {
  id: number;
  email: string;
  full_name: string;
  is_active: boolean;
  group_id: number | null;
}

interface TotpChallenge {
  partial_token: string;
}

interface AuthContextType {
  admin: AdminUser | null;
  peer: PeerUser | null;
  isAdminAuthenticated: boolean;
  isPeerAuthenticated: boolean;
  isLoading: boolean;
  totpChallenge: TotpChallenge | null;
  adminLogin: (username: string, password: string) => Promise<boolean>;
  completeTotpLogin: (totp_code: string | null, remember_device: boolean, recovery_code?: string) => Promise<void>;
  cancelTotpChallenge: () => void;
  userLogin: (email: string, passcode: string) => Promise<void>;
  adminLogout: () => void;
  peerLogout: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [admin, setAdmin] = useState<AdminUser | null>(null);
  const [peer, setPeer] = useState<PeerUser | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [totpChallenge, setTotpChallenge] = useState<TotpChallenge | null>(null);

  useEffect(() => {
    const initializeAuth = async () => {
      const adminToken = localStorage.getItem('admin_token');
      const portalToken = localStorage.getItem('portal_token');

      try {
        if (adminToken) {
          const res = await client.get('/api/admin/me');
          setAdmin(res.data);
        }
      } catch (err: unknown) {
        // Only a rejected token ends the session. A network blip or a 5xx while
        // the container restarts (deploys!) used to log the admin out too.
        if (isAuthRejection(err)) localStorage.removeItem('admin_token');
      }

      try {
        if (portalToken) {
          const res = await client.get('/api/portal/me');
          setPeer(res.data);
        }
      } catch (err: unknown) {
        if (isAuthRejection(err)) localStorage.removeItem('portal_token');
      }

      setIsLoading(false);
    };

    initializeAuth();
  }, []);

  const adminLogin = async (username: string, password: string): Promise<boolean> => {
    setIsLoading(true);
    try {
      const params = new URLSearchParams();
      params.append('username', username);
      params.append('password', password);

      const trustToken = localStorage.getItem('admin_trust_token');
      const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
      if (trustToken) headers['X-Trust-Token'] = trustToken;

      const res = await client.post('/api/admin/login', params, { headers });

      if (res.data.requires_totp) {
        setTotpChallenge({ partial_token: res.data.partial_token });
        return true; // caller: TOTP step needed
      }

      localStorage.setItem('admin_token', res.data.access_token);
      const meRes = await client.get('/api/admin/me');
      setAdmin(meRes.data);
      return false; // caller: login complete
    } catch (error) {
      localStorage.removeItem('admin_token');
      setAdmin(null);
      throw error;
    } finally {
      setIsLoading(false);
    }
  };

  const completeTotpLogin = async (totp_code: string | null, remember_device: boolean, recovery_code?: string) => {
    if (!totpChallenge) return;
    setIsLoading(true);
    try {
      const body: Record<string, unknown> = { partial_token: totpChallenge.partial_token, remember_device };
      if (recovery_code) body.recovery_code = recovery_code;
      else body.totp_code = totp_code;
      const res = await client.post('/api/admin/totp/verify-login', body);

      if (res.data.device_trust_token) {
        localStorage.setItem('admin_trust_token', res.data.device_trust_token);
      }

      localStorage.setItem('admin_token', res.data.access_token);
      setTotpChallenge(null);
      const meRes = await client.get('/api/admin/me');
      setAdmin(meRes.data);
    } finally {
      setIsLoading(false);
    }
  };

  const cancelTotpChallenge = () => {
    setTotpChallenge(null);
  };

  const userLogin = async (email: string, passcode: string) => {
    setIsLoading(true);
    try {
      const res = await client.post('/api/portal/login', { email, passcode });
      localStorage.setItem('portal_token', res.data.access_token);
      const meRes = await client.get('/api/portal/me');
      setPeer(meRes.data);
    } catch (error) {
      localStorage.removeItem('portal_token');
      setPeer(null);
      throw error;
    } finally {
      setIsLoading(false);
    }
  };

  const adminLogout = () => {
    localStorage.removeItem('admin_token');
    setAdmin(null);
  };

  const peerLogout = () => {
    localStorage.removeItem('portal_token');
    setPeer(null);
  };

  return (
    <AuthContext.Provider
      value={{
        admin,
        peer,
        isAdminAuthenticated: !!admin,
        isPeerAuthenticated: !!peer,
        isLoading,
        totpChallenge,
        adminLogin,
        completeTotpLogin,
        cancelTotpChallenge,
        userLogin,
        adminLogout,
        peerLogout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

// eslint-disable-next-line react-refresh/only-export-components
export const useAuth = () => {
  const context = useContext(AuthContext);
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
