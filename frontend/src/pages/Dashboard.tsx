import React, { useState, useEffect, useRef, useCallback } from 'react';
import Layout from '../components/Layout';
import Badge from '../components/Badge';
import client, { API_URL } from '../api/client';
import { identityLabel } from '../utils/identity';
import {
  formatBytes, formatSpeed, formatRelativeTime, parseConnectedSince, formatConnectedSince,
} from '../utils/format';
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from 'recharts';
import {
  Laptop,
  ArrowUp,
  ArrowDown,
  UserX,
  Activity,
  Network,
  Wifi,
  WifiOff,
  History,
  Server
} from 'lucide-react';

// OpenVPN management interface (status 3, tab-delimited) yalnızca BAĞLI istemcileri döndürür.
// WireGuard'daki gibi online/offline ayrımı veya last_handshake yoktur —
// listedeki her satır canlı bir bağlantıdır.
interface ActiveConnection {
  device_username: string;
  device_name: string;
  user_email: string | null;
  user_full_name: string | null;
  virtual_ip: string;
  real_address: string;
  rx_bytes: number;
  tx_bytes: number;
  connected_since: string;
  // Epoch seconds from `status 3` — the unambiguous session start. The
  // `connected_since` text next to it is in the server's local time, so it is
  // display-only and must not be parsed by the browser.
  connected_since_t: string;
  group_name: string | null;
}

// Son bağlantılar: SystemLog'daki VPN_CONNECT/VPN_DISCONNECT olaylarından beslenir.
// Aktif bağlantılardan farklı olarak artık bağlı olmayan oturumların geçmişini de gösterir.
interface RecentConnection {
  id: number;
  timestamp: string;
  event_type: 'VPN_CONNECT' | 'VPN_DISCONNECT';
  actor: string | null;
  user_full_name: string | null;
  device_name: string | null;
  ip_address: string | null;
  details: string | null;
}

// VPN IP havuzu doluluğu. `warn` eşik kararını sunucu verir — eşik tek yerde
// (IP_POOL_ALERT_PERCENT) dursun diye frontend kendi kopyasını tutmaz.
interface IpPool {
  subnet: string;
  total: number;
  used: number;
  free: number;
  percent: number;
  threshold_percent: number;
  warn: boolean;
}

interface AdminPageProps {
  currentView: string;
  onViewChange: (view: string) => void;
}

const Dashboard: React.FC<AdminPageProps> = ({ currentView, onViewChange }) => {
  const [connections, setConnections] = useState<ActiveConnection[]>([]);
  const [groupFilter, setGroupFilter] = useState<string>('');
  const [sortDir, setSortDir] = useState<'desc' | 'asc'>('desc');
  const [hourlyStats, setHourlyStats] = useState<{ hour: string; active_count: number }[]>([]);
  const [ipPool, setIpPool] = useState<IpPool | null>(null);
  const lastStatsRef = useRef<{ time: number; rx: number; tx: number } | null>(null);

  // Live speed tracking in bytes/sec
  const [liveUploadSpeed, setLiveUploadSpeed] = useState<number>(0);
  const [liveDownloadSpeed, setLiveDownloadSpeed] = useState<number>(0);

  const [isSystemOnline, setIsSystemOnline] = useState<boolean>(true);
  const [recentConnections, setRecentConnections] = useState<RecentConnection[]>([]);
  const eventSourceRef = useRef<EventSource | null>(null);

  // Son bağlantılar feed'i — log tabanlı, 15 sn'de bir tazelenir (+ kick sonrası).
  const fetchRecent = useCallback(async () => {
    try {
      const res = await client.get('/api/connections/recent');
      setRecentConnections(res.data);
    } catch { /* sessiz — auth hataları interceptor'da */ }
  }, []);

  useEffect(() => {
    fetchRecent();
    const id = setInterval(fetchRecent, 15000);
    return () => clearInterval(id);
  }, [fetchRecent]);

  useEffect(() => {
    client.get('/api/connections/stats').then(res => setHourlyStats(res.data)).catch(() => {});
  }, []);

  // IP havuzu yavaş değişir (yalnız cihaz ekleme/silme ile) — 5 dakikada bir yeter.
  useEffect(() => {
    const load = () => client.get('/api/connections/ip-pool')
      .then(res => setIpPool(res.data)).catch(() => {});
    load();
    const id = setInterval(load, 300000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    // Live connections via SSE. EventSource can't send auth headers, so we
    // fetch a short-lived `scope=sse` ticket (with the bearer header) and pass
    // it in the URL — the long-lived admin JWT never appears in URLs/logs.
    // On error we reconnect with a fresh ticket (with backoff) so a transient
    // blip doesn't leave the dashboard stuck offline.
    let cancelled = false;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let renewTimer: ReturnType<typeof setTimeout> | null = null;
    let retryDelay = 2000; // grows to max 30s
    const TICKET_RENEW_MS = 280_000; // server closes the stream at 300s (ticket exp)

    const clearLiveState = () => {
      setConnections([]);
      setLiveDownloadSpeed(0);
      setLiveUploadSpeed(0);
      lastStatsRef.current = null;
    };

    const connect = async () => {
      if (cancelled) return;
      const ticketRes = await client.get('/api/connections/sse-ticket').catch(() => null);
      if (!ticketRes) {
        // Couldn't get a ticket (e.g. token expired) — retry later
        setIsSystemOnline(false);
        clearLiveState();
        retryTimer = setTimeout(connect, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 30000);
        return;
      }
      const ticket = ticketRes.data.ticket as string;
      if (cancelled) return;

      const eventSource = new EventSource(`${API_URL}/api/connections/sse?token=${encodeURIComponent(ticket)}`);
      eventSourceRef.current = eventSource;

      // Planned renewal: reconnect with a fresh ticket BEFORE the server closes
      // the stream at ticket expiry. Without this the expiry lands in onerror,
      // which flashes "Management Offline" and clears the table every 5 minutes.
      if (renewTimer) clearTimeout(renewTimer);
      renewTimer = setTimeout(() => {
        if (cancelled) return;
        eventSource.close();
        connect(); // state is left intact — next message simply continues the feed
      }, TICKET_RENEW_MS);

      eventSource.addEventListener('management_unavailable', () => {
        setIsSystemOnline(false);
        clearLiveState();
      });

      eventSource.onmessage = (event) => {
        try {
          const data: ActiveConnection[] = JSON.parse(event.data);
          setConnections(data);
          setIsSystemOnline(true);
          retryDelay = 2000; // healthy → reset backoff

          const totalRx = data.reduce((acc, p) => acc + p.rx_bytes, 0);
          const totalTx = data.reduce((acc, p) => acc + p.tx_bytes, 0);
          const currentTime = Date.now();

          if (lastStatsRef.current) {
            const timeDelta = (currentTime - lastStatsRef.current.time) / 1000;
            if (timeDelta > 0) {
              const rawDl = Math.max(0, (totalRx - lastStatsRef.current.rx) / timeDelta);
              const rawUl = Math.max(0, (totalTx - lastStatsRef.current.tx) / timeDelta);
              // Exponential moving average (α=0.4) to smooth out spikes
              setLiveDownloadSpeed(prev => prev * 0.6 + rawDl * 0.4);
              setLiveUploadSpeed(prev => prev * 0.6 + rawUl * 0.4);
            }
          }

          lastStatsRef.current = { time: currentTime, rx: totalRx, tx: totalTx };
        } catch (err) {
          console.error("Failed to parse SSE payload", err);
        }
      };

      eventSource.onerror = (err) => {
        console.error("SSE connection failure", err);
        setIsSystemOnline(false);
        clearLiveState();
        eventSource.close();
        if (renewTimer) clearTimeout(renewTimer);
        if (!cancelled) {
          retryTimer = setTimeout(connect, retryDelay);
          retryDelay = Math.min(retryDelay * 2, 30000);
        }
      };
    };

    connect();

    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (renewTimer) clearTimeout(renewTimer);
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
      }
    };
  }, []);

  const handleKickConnection = async (deviceUsername: string) => {
    const confirmKick = window.confirm("Bu cihaz kalıcı olarak devre dışı bırakılacak ve bağlantısı kesilecek. Kullanıcılar menüsünden tekrar aktifleştirebilirsiniz. Devam edilsin mi?");
    if (!confirmKick) return;

    try {
      await client.post(`/api/connections/kick?device_username=${encodeURIComponent(deviceUsername)}`);
      // Update local state instantly before next SSE poll
      setConnections(prev => prev.filter(p => p.device_username !== deviceUsername));
      fetchRecent(); // kick logs a VPN_DISCONNECT → reflect it in the feed
    } catch {
      alert("Bağlantı kesilemedi.");
    }
  };

  // Unique group names for filter chips
  const groups = Array.from(new Set(connections.map(p => p.group_name).filter(Boolean))) as string[];

  // Apply group filter
  const groupFiltered = groupFilter ? connections.filter(p => p.group_name === groupFilter) : connections;
  const totalConnected = groupFiltered.length;

  const sortedConnections = [...groupFiltered].sort((a, b) => sortDir === 'desc'
    ? parseConnectedSince(b.connected_since_t) - parseConnectedSince(a.connected_since_t)
    : parseConnectedSince(a.connected_since_t) - parseConnectedSince(b.connected_since_t)
  );
  const accumulativeRx = groupFiltered.reduce((acc, p) => acc + p.rx_bytes, 0);
  const accumulativeTx = groupFiltered.reduce((acc, p) => acc + p.tx_bytes, 0);

  return (
    <Layout currentView={currentView} onViewChange={onViewChange} role="admin">
      <div className="page-header">
        <div className="page-title-area">
          <h1>Sistem İzleme (Dashboard)</h1>
          <p>OpenVPN sunucusunun bant genişliği ve aktif bağlantı verilerini canlı izleyin.</p>
        </div>
        <div style={{ display: 'flex', gap: '1rem', alignItems: 'center' }}>
          <Badge variant={isSystemOnline ? 'success' : 'danger'}>
            {isSystemOnline ? 'Management Online' : 'Management Offline'}
          </Badge>
          <span className="status-pill online">
            <span className="status-indicator-dot"></span>
            Interface: tun0
          </span>
        </div>
      </div>

      {/* KPI Cards Grid */}
      <div className="kpi-grid">
        <div className="glass-card kpi-card">
          <div className="kpi-details">
            <h3>Bağlı Cihazlar</h3>
            <p>{totalConnected}</p>
          </div>
          <div className="kpi-icon-container" style={{ color: 'var(--accent)' }}>
            <Laptop size={24} />
          </div>
        </div>

        <div className="glass-card kpi-card">
          <div className="kpi-details">
            <h3>Canlı Download</h3>
            <p style={{ color: 'var(--accent)' }}>{formatSpeed(liveDownloadSpeed)}</p>
          </div>
          <div className="kpi-icon-container" style={{ color: 'var(--accent)', background: 'var(--accent-glow)' }}>
            <ArrowDown size={24} />
          </div>
        </div>

        <div className="glass-card kpi-card">
          <div className="kpi-details">
            <h3>Canlı Upload</h3>
            <p style={{ color: 'var(--primary-hover)' }}>{formatSpeed(liveUploadSpeed)}</p>
          </div>
          <div className="kpi-icon-container" style={{ color: 'var(--primary)', background: 'var(--primary-glow)' }}>
            <ArrowUp size={24} />
          </div>
        </div>

        <div className="glass-card kpi-card">
          <div className="kpi-details">
            <h3>Toplam Trafik</h3>
            <p style={{ fontSize: '1.25rem' }}>
              <span style={{ color: 'var(--accent)' }}>↓ {formatBytes(accumulativeRx)}</span>
              <br />
              <span style={{ color: 'var(--primary-hover)' }}>↑ {formatBytes(accumulativeTx)}</span>
            </p>
          </div>
          <div className="kpi-icon-container">
            <Network size={24} />
          </div>
        </div>

        {ipPool && (
          <div className="glass-card kpi-card">
            <div className="kpi-details">
              <h3>IP Havuzu</h3>
              <p style={{ color: ipPool.warn ? '#f59e0b' : undefined }}>
                {ipPool.used}<span style={{ fontSize: '0.9rem', color: 'var(--text-muted)' }}>/{ipPool.total}</span>
              </p>
              <span style={{ fontSize: '0.75rem', color: ipPool.warn ? '#f59e0b' : 'var(--text-muted)' }}>
                {ipPool.subnet} — %{ipPool.percent}
                {ipPool.warn ? ` · havuz doluyor, ${ipPool.free} boş` : ''}
              </span>
            </div>
            <div className="kpi-icon-container" style={ipPool.warn ? { color: '#f59e0b' } : undefined}>
              <Server size={24} />
            </div>
          </div>
        )}
      </div>

      {/* 24h Active Connections Chart */}
      {hourlyStats.length > 0 && (
        <div className="glass-card" style={{ padding: '1.25rem 1.5rem' }}>
          <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.1rem', marginBottom: '1rem', color: 'var(--text-secondary)' }}>
            Son 24 Saat — Aktif Bağlantı Sayısı
          </h2>
          <ResponsiveContainer width="100%" height={160}>
            <AreaChart data={hourlyStats} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="gradActive" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="var(--accent)" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="var(--accent)" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
              <XAxis
                dataKey="hour"
                tickFormatter={(v: string) => new Date(v).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' })}
                tick={{ fontSize: 11, fill: 'var(--text-muted)' }}
                tickLine={false}
                axisLine={false}
                interval="preserveStartEnd"
              />
              <YAxis
                allowDecimals={false}
                tick={{ fontSize: 11, fill: 'var(--text-muted)' }}
                tickLine={false}
                axisLine={false}
              />
              <Tooltip
                contentStyle={{ background: 'var(--bg-card)', border: '1px solid var(--border)', borderRadius: '8px', fontSize: '0.8rem' }}
                labelFormatter={(v) => new Date(String(v)).toLocaleString('tr-TR', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: 'short' })}
                formatter={(v) => [v, 'Aktif cihaz']}
              />
              <Area type="monotone" dataKey="active_count" stroke="var(--accent)" strokeWidth={2} fill="url(#gradActive)" dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Main Active Connections Table */}
      <div className="glass-card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '1.5rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.35rem', display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <Activity size={20} className="text-accent" />
            Aktif Bağlantılar
          </h2>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
            {/* Access profile filter chips */}
            {groups.length > 0 && (
              <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                <button
                  onClick={() => setGroupFilter('')}
                  style={{
                    padding: '0.3rem 0.75rem',
                    borderRadius: '50px',
                    border: `1px solid ${!groupFilter ? 'hsla(220,20%,100%,0.25)' : 'var(--border)'}`,
                    background: !groupFilter ? 'hsla(220,20%,100%,0.08)' : 'transparent',
                    color: !groupFilter ? 'var(--text-primary)' : 'var(--text-muted)',
                    cursor: 'pointer', fontSize: '0.78rem', fontWeight: 600,
                  }}
                >
                  Tüm Profiller
                </button>
                {groups.map(g => (
                  <button
                    key={g}
                    onClick={() => setGroupFilter(groupFilter === g ? '' : g)}
                    style={{
                      padding: '0.3rem 0.75rem',
                      borderRadius: '50px',
                      border: `1px solid ${groupFilter === g ? 'hsla(99,0%,70%,0.35)' : 'var(--border)'}`,
                      background: groupFilter === g ? 'hsla(220,20%,100%,0.1)' : 'transparent',
                      color: groupFilter === g ? 'var(--text-primary)' : 'var(--text-muted)',
                      cursor: 'pointer', fontSize: '0.78rem', fontWeight: 600,
                    }}
                  >
                    {g}
                  </button>
                ))}
              </div>
            )}
            <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>↻ 5s</span>
          </div>
        </div>

        <div className="table-container">
          <table className="premium-table">
            <thead>
              <tr>
                <th>Cihaz / Kullanıcı</th>
                <th>VPN IP Adresi</th>
                <th>Uzak Endpoint Address</th>
                <th>Grup</th>
                <th>Toplam Download</th>
                <th>Toplam Upload</th>
                <th
                  onClick={() => setSortDir(d => d === 'desc' ? 'asc' : 'desc')}
                  style={{ cursor: 'pointer', userSelect: 'none', whiteSpace: 'nowrap' }}
                >
                  Bağlantı Zamanı {sortDir === 'desc' ? '↓' : '↑'}
                </th>
                <th>Durum</th>
                <th style={{ textAlign: 'right' }}>İşlem</th>
              </tr>
            </thead>
            <tbody>
              {sortedConnections.length > 0 ? (
                sortedConnections.map((conn) => (
                  <tr key={conn.device_username}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{identityLabel(conn.user_full_name, conn.user_email, conn.device_name)}</div>
                      <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{conn.user_email || conn.device_username}</div>
                    </td>
                    <td style={{ fontFamily: 'monospace', color: 'var(--accent)' }}>{conn.virtual_ip}</td>
                    <td style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>{conn.real_address}</td>
                    <td>
                      <Badge variant="primary">{conn.group_name || 'Grup Yok'}</Badge>
                    </td>
                    <td>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem', color: 'var(--accent)' }}>
                        <ArrowDown size={12} />
                        {formatBytes(conn.rx_bytes)}
                      </span>
                    </td>
                    <td>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.25rem', color: 'var(--primary-hover)' }}>
                        <ArrowUp size={12} />
                        {formatBytes(conn.tx_bytes)}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.85rem' }}>{formatConnectedSince(conn.connected_since_t)}</td>
                    <td>
                      <span className="status-pill online" style={{ padding: '0.25rem 0.65rem', fontSize: '0.75rem' }}>
                        <span className="status-indicator-dot"></span>
                        Bağlı
                      </span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        className="btn btn-danger"
                        style={{ padding: '0.4rem 0.65rem', borderRadius: '8px' }}
                        onClick={() => handleKickConnection(conn.device_username)}
                        title="Bağlantıyı kes ve cihazı devre dışı bırak"
                      >
                        <UserX size={15} />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '3rem' }}>
                    Şu anda bağlı OpenVPN istemcisi bulunmuyor.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Son Bağlantılar (recent connect/disconnect feed) */}
      <div className="glass-card" style={{ marginTop: '1.5rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '1.25rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.35rem', display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <History size={20} className="text-accent" />
            Son Bağlantılar
          </h2>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>Son bağlanma / ayrılma olayları · ↻ 15s</span>
        </div>

        {recentConnections.length > 0 ? (
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            {recentConnections.map((ev, idx) => {
              const isConnect = ev.event_type === 'VPN_CONNECT';
              const color = isConnect ? '#34d399' : 'var(--danger)';
              return (
                <div
                  key={ev.id}
                  style={{
                    display: 'flex', alignItems: 'center', gap: '0.85rem',
                    padding: '0.7rem 0.25rem',
                    borderBottom: idx < recentConnections.length - 1 ? '1px solid var(--border)' : 'none',
                  }}
                >
                  <div style={{
                    width: 34, height: 34, borderRadius: '50%', flexShrink: 0,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    background: isConnect ? 'rgba(52,211,153,0.12)' : 'rgba(239,68,68,0.12)',
                    color,
                  }}>
                    {isConnect ? <Wifi size={16} /> : <WifiOff size={16} />}
                  </div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontWeight: 600, fontSize: '0.9rem' }}>
                      {identityLabel(ev.user_full_name, ev.actor, ev.device_name)}
                      <span style={{ fontWeight: 500, color, marginLeft: '0.45rem', fontSize: '0.82rem' }}>
                        {isConnect ? 'bağlandı' : 'ayrıldı'}
                      </span>
                    </div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {ev.actor || '—'}{ev.details ? ` · ${ev.details}` : ''}
                    </div>
                  </div>
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap', flexShrink: 0 }}>
                    {formatRelativeTime(ev.timestamp)}
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '2.5rem' }}>
            Henüz bağlantı kaydı yok.
          </div>
        )}
      </div>
    </Layout>
  );
};

export default Dashboard;
