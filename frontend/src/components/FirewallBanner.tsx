import React, { useState, useEffect, useCallback } from 'react';
import { ShieldAlert, RefreshCw, Wrench } from 'lucide-react';
import client, { apiError } from '../api/client';
import { useAuth } from '../contexts/AuthContext';

interface FirewallStatus {
  degraded: boolean;
  reason: string;
  firewall?: { degraded: boolean; reason: string };
  push_routes?: { degraded: boolean; reason: string };
  ccd?: { degraded: boolean; reason: string };
  management?: { degraded: boolean; reason: string };
}

/** Polls host enforcement health and, when degraded, shows a red banner with a
 *  repair action (master admin only → POST /api/admin/reconcile). */
const FirewallBanner: React.FC = () => {
  const { admin } = useAuth();
  const [status, setStatus] = useState<FirewallStatus | null>(null);
  const [repairing, setRepairing] = useState(false);
  const [repairError, setRepairError] = useState('');

  const fetchStatus = useCallback(async () => {
    try {
      const res = await client.get('/api/admin/firewall-status');
      setStatus(res.data);
    } catch { /* 401 handled by interceptor; ignore transient errors */ }
  }, []);

  useEffect(() => {
    fetchStatus();
    const id = setInterval(fetchStatus, 30000);
    return () => clearInterval(id);
  }, [fetchStatus]);

  const handleRepair = async () => {
    setRepairing(true);
    setRepairError('');
    try {
      await client.post('/api/admin/reconcile');
      await fetchStatus();
    } catch (err: unknown) {
      setRepairError(apiError(err, 'Onarım başarısız oldu'));
    } finally {
      setRepairing(false);
    }
  };

  if (!status?.degraded) return null;

  const isMaster = admin?.role === 'master';

  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: '0.75rem',
        flexWrap: 'wrap',
        background: 'rgba(239,68,68,0.12)',
        border: '1px solid rgba(239,68,68,0.4)',
        color: '#fca5a5',
        borderRadius: '10px',
        padding: '0.85rem 1.1rem',
        marginBottom: '1.25rem',
        fontSize: '0.88rem',
      }}
    >
      <ShieldAlert size={18} style={{ flexShrink: 0, color: 'var(--danger)' }} />
      <div style={{ flex: 1, minWidth: '220px' }}>
        <strong style={{ color: 'var(--danger)' }}>VPN host senkronizasyonu hatalı durumda.</strong>{' '}
        Firewall, global route dosyası, CCD veya OpenVPN management durumu tam sağlıklı değil.
        {status.reason ? <span style={{ opacity: 0.85 }}> ({status.reason})</span> : null}
        {repairError && (
          <div style={{ marginTop: '0.35rem', color: 'var(--danger)' }}>{repairError}</div>
        )}
        {!isMaster && (
          <div style={{ marginTop: '0.35rem', opacity: 0.85 }}>
            Onarmak için bir master admin ile iletişime geçin.
          </div>
        )}
      </div>
      {isMaster && (
        <button
          className="btn btn-danger"
          style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', whiteSpace: 'nowrap' }}
          onClick={handleRepair}
          disabled={repairing}
        >
          {repairing ? <RefreshCw size={15} className="animate-spin" /> : <Wrench size={15} />}
          {repairing ? 'Onarılıyor...' : 'Host’u Onar'}
        </button>
      )}
    </div>
  );
};

export default FirewallBanner;
