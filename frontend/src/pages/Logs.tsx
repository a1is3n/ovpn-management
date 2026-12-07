import React, { useState, useEffect, useCallback, useRef } from 'react';
import Layout from '../components/Layout';
import Select from '../components/Select';
import client, { API_URL, apiError } from '../api/client';
import { formatBytes, formatTimestamp } from '../utils/format';
import { useAuth } from '../contexts/AuthContext';
import { RefreshCw, Search, ChevronLeft, ChevronRight, ShieldAlert, Wifi, WifiOff, LogIn, UserPlus, Trash2, Settings, Download, FileSpreadsheet, FileText, Shield, ShieldCheck, CalendarDays, ArrowDown, ArrowUp, Undo2, Activity, Server } from 'lucide-react';
import { BRAND } from '../brand';

interface LogEntry {
  id: number;
  timestamp: string;
  event_type: string;
  severity: string;
  actor: string | null;
  user_full_name: string | null;
  device_name: string | null;
  ip_address: string | null;
  details: string | null;
}

interface ConnectionSummaryRow {
  user_id: number;
  user_email: string | null;
  user_full_name: string | null;
  device_id: number;
  device_name: string;
  device_username: string;
  connection_count: number;
  rx_bytes: number;
  tx_bytes: number;
  total_bytes: number;
  last_seen_at: string | null;
}

interface ConnectionSummary {
  date: string;
  total_users: number;
  total_devices: number;
  total_connections: number;
  rx_bytes: number;
  tx_bytes: number;
  total_bytes: number;
  rows: ConnectionSummaryRow[];
}

interface AdminPageProps {
  currentView: string;
  onViewChange: (view: string) => void;
}

const EVENT_LABELS: Record<string, string> = {
  ADMIN_LOGIN:        'Admin Girişi',
  ADMIN_LOGIN_FAIL:   'Admin Giriş Hatalı',
  PORTAL_LOGIN:       'Portal Girişi',
  PORTAL_LOGIN_FAIL:  'Portal Giriş Hatalı',
  PORTAL_ACTION:      'Portal İşlemi',
  SYSTEM_START:       'Panel Başlatıldı',
  VPN_CONNECT:        'VPN Bağlandı',
  VPN_DISCONNECT:     'VPN Kesildi',
  VPN_FLAPPING:       'Sık Yeniden Bağlanma',
  IP_POOL_LOW:        'IP Havuzu Doluyor',
  DEVICE_CREATE:      'Cihaz Eklendi',
  DEVICE_DELETE:      'Cihaz Silindi',
  ADMIN_ACTION:       'Admin İşlemi',
  ACL_GROUP_CREATE:   'Grup Oluşturuldu',
  ACL_GROUP_UPDATE:   'Grup Güncellendi',
  ACL_GROUP_DELETE:   'Grup Silindi',
  ACL_RULE_CREATE:    'ACL Kuralı Eklendi',
  ACL_RULE_UPDATE:    'ACL Kuralı Güncellendi',
  ACL_RULE_TOGGLE:    'ACL Kuralı Aç/Kapa',
  ACL_RULE_DELETE:    'ACL Kuralı Silindi',
  ACL_RULE_RESTORE:   'ACL Kuralı Geri Alındı',
};

const EVENT_ICONS: Record<string, React.ReactNode> = {
  ADMIN_LOGIN:        <LogIn size={13} />,
  ADMIN_LOGIN_FAIL:   <ShieldAlert size={13} />,
  PORTAL_LOGIN:       <LogIn size={13} />,
  PORTAL_LOGIN_FAIL:  <ShieldAlert size={13} />,
  PORTAL_ACTION:      <Settings size={13} />,
  SYSTEM_START:       <Activity size={13} />,
  VPN_CONNECT:        <Wifi size={13} />,
  VPN_DISCONNECT:     <WifiOff size={13} />,
  VPN_FLAPPING:       <ShieldAlert size={13} />,
  IP_POOL_LOW:        <Server size={13} />,
  DEVICE_CREATE:      <UserPlus size={13} />,
  DEVICE_DELETE:      <Trash2 size={13} />,
  ADMIN_ACTION:       <Settings size={13} />,
  ACL_GROUP_CREATE:   <Shield size={13} />,
  ACL_GROUP_UPDATE:   <Shield size={13} />,
  ACL_GROUP_DELETE:   <Trash2 size={13} />,
  ACL_RULE_CREATE:    <ShieldCheck size={13} />,
  ACL_RULE_UPDATE:    <ShieldCheck size={13} />,
  ACL_RULE_TOGGLE:    <ShieldCheck size={13} />,
  ACL_RULE_DELETE:    <Trash2 size={13} />,
  ACL_RULE_RESTORE:   <Undo2 size={13} />,
};

const SEVERITY_STYLE: Record<string, React.CSSProperties> = {
  INFO:    { background: 'rgba(6,182,212,0.12)', color: 'var(--accent)', border: '1px solid rgba(6,182,212,0.3)' },
  WARNING: { background: 'rgba(245,158,11,0.12)', color: '#f59e0b', border: '1px solid rgba(245,158,11,0.3)' },
  ERROR:   { background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid rgba(239,68,68,0.3)' },
};

const CATEGORY_OPTIONS = [
  { value: 'admin_portal', label: 'Admin Portal' },
  { value: 'user_portal',  label: 'User Portal' },
  { value: 'vpn',          label: 'VPN' },
  { value: 'device',       label: 'Cihaz' },
  { value: 'acl',          label: 'ACL / Firewall' },
  { value: 'admin_action', label: 'Admin İşlemi' },
  { value: 'system',       label: 'Sistem' },
];

const CATEGORY_TO_EVENTS: Record<string, string> = {
  admin_portal: 'ADMIN_LOGIN,ADMIN_LOGIN_FAIL',
  user_portal:  'PORTAL_LOGIN,PORTAL_LOGIN_FAIL,PORTAL_ACTION',
  vpn:          'VPN_CONNECT,VPN_DISCONNECT,VPN_FLAPPING',
  device:       'DEVICE_CREATE,DEVICE_DELETE',
  acl:          'ACL_GROUP_CREATE,ACL_GROUP_UPDATE,ACL_GROUP_DELETE,ACL_RULE_CREATE,ACL_RULE_UPDATE,ACL_RULE_TOGGLE,ACL_RULE_DELETE,ACL_RULE_RESTORE',
  admin_action: 'ADMIN_ACTION',
  system:       'SYSTEM_START,IP_POOL_LOW',
};
const PAGE_LIMIT = 50;

// ACL rule events that can be undone via POST /api/groups/rules/restore (C2).
const RESTORABLE_EVENTS = new Set([
  'ACL_RULE_CREATE', 'ACL_RULE_UPDATE', 'ACL_RULE_TOGGLE', 'ACL_RULE_DELETE',
]);

const formatDateInputLocal = (date: Date) => {
  const yyyy = date.getFullYear();
  const mm = String(date.getMonth() + 1).padStart(2, '0');
  const dd = String(date.getDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
};

type AclRuleSnapshot = {
  id?: number;
  group_id?: number | null;
  group_name?: string | null;
  target_network?: string;
  action?: string;
  priority?: number;
  port?: number | null;
  port_spec?: string | null;
  protocol?: string | null;
  is_active?: boolean;
  description?: string | null;
  created_at?: string | null;
};

type AclGroupSnapshot = {
  id?: number;
  name?: string;
  description?: string | null;
  rules?: AclRuleSnapshot[];
};

type AuditDetails = {
  before?: AclRuleSnapshot | AclGroupSnapshot;
  after?: AclRuleSnapshot | AclGroupSnapshot;
  // ACL_RULE_RESTORE payloads carry the rule that was restored / removed instead.
  restored?: AclRuleSnapshot;
  removed?: AclRuleSnapshot;
  undo?: string;
};

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const parseAuditDetails = (details: string | null): AuditDetails | null => {
  if (!details) return null;
  try {
    const parsed: unknown = JSON.parse(details);
    return isObject(parsed) ? parsed as AuditDetails : null;
  } catch {
    return null;
  }
};

const ruleLabel = (rule: AclRuleSnapshot | undefined) => {
  if (!rule) return '';
  const profile = rule.group_id == null ? 'Global' : (rule.group_name || `Profil #${rule.group_id}`);
  const target = rule.target_network || '—';
  const action = rule.action || '—';
  const port = rule.port_spec || (rule.port ? String(rule.port) : 'Tümü');
  const proto = rule.protocol || 'Tümü';
  return `${profile}, Hedef: ${target}, Aksiyon: ${action}, Port: ${port}, Protokol: ${proto}`;
};

const groupLabel = (group: AclGroupSnapshot | undefined) => {
  if (!group) return '';
  const name = group.name || `Grup #${group.id ?? '—'}`;
  return group.description ? `${name} (${group.description})` : name;
};

const changedFields = (before: AclRuleSnapshot, after: AclRuleSnapshot) => {
  const labels: Record<keyof AclRuleSnapshot, string> = {
    id: 'ID',
    group_id: 'Profil',
    group_name: 'Profil',
    target_network: 'Hedef',
    action: 'Aksiyon',
    priority: 'Öncelik',
    port: 'Port',
    port_spec: 'Port',
    protocol: 'Protokol',
    is_active: 'Durum',
    description: 'Açıklama',
    created_at: 'Oluşturulma',
  };
  const profile = (rule: AclRuleSnapshot) =>
    rule.group_id == null ? 'Global' : (rule.group_name || `Profil #${rule.group_id}`);
  const format = (key: keyof AclRuleSnapshot, value: unknown) => {
    if (key === 'group_id') return value == null ? 'Global' : `Profil #${value}`;
    if (key === 'is_active') return value ? 'Aktif' : 'Pasif';
    if (key === 'description') return value ? `"${value}"` : '—';
    if (value === null || value === undefined || value === '') return 'Tümü';
    return String(value);
  };
  return (Object.keys(labels) as (keyof AclRuleSnapshot)[])
    // A key missing on one side is a snapshot from before that field existed
    // (e.g. description, 0021) — not a change.
    .filter(key => key !== 'id' && key !== 'group_name' && key !== 'created_at'
      && key in before && key in after && before[key] !== after[key])
    .map(key => key === 'group_id'
      ? `${labels[key]}: ${profile(before)} → ${profile(after)}`
      : `${labels[key]}: ${format(key, before[key])} → ${format(key, after[key])}`)
    .join(', ');
};

const formatLogDetails = (log: Pick<LogEntry, 'event_type' | 'details'>) => {
  const audit = parseAuditDetails(log.details);
  if (!audit) return log.details || '—';

  const before = audit.before as AclRuleSnapshot | AclGroupSnapshot | undefined;
  const after = audit.after as AclRuleSnapshot | AclGroupSnapshot | undefined;
  const beforeRule = before as AclRuleSnapshot | undefined;
  const afterRule = after as AclRuleSnapshot | undefined;
  const beforeGroup = before as AclGroupSnapshot | undefined;
  const afterGroup = after as AclGroupSnapshot | undefined;

  switch (log.event_type) {
    case 'ACL_RULE_CREATE':
      return `ACL kuralı eklendi — ${ruleLabel(afterRule)}`;
    case 'ACL_RULE_TOGGLE':
      return `ACL kuralı ${afterRule?.is_active ? 'aktif edildi' : 'pasif edildi'} — ${ruleLabel(afterRule)}`;
    case 'ACL_RULE_UPDATE': {
      const diff = beforeRule && afterRule ? changedFields(beforeRule, afterRule) : '';
      return `ACL kuralı güncellendi — ${diff || ruleLabel(afterRule)}`;
    }
    case 'ACL_RULE_DELETE':
      return `ACL kuralı silindi — ${ruleLabel(beforeRule)}`;
    case 'ACL_GROUP_CREATE':
      return `Erişim profili oluşturuldu — ${groupLabel(afterGroup)}`;
    case 'ACL_GROUP_UPDATE':
      return `Erişim profili güncellendi — ${groupLabel(beforeGroup)} → ${groupLabel(afterGroup)}`;
    case 'ACL_GROUP_DELETE':
      return `Erişim profili silindi — ${groupLabel(beforeGroup)}`;
    case 'ACL_RULE_RESTORE':
      return audit.removed
        ? `ACL kural oluşturma geri alındı — ${ruleLabel(audit.removed)}`
        : `ACL değişikliği geri alındı — ${ruleLabel(audit.restored)}`;
    default:
      return log.details || '—';
  }
};

const Logs: React.FC<AdminPageProps> = ({ currentView, onViewChange }) => {
  const { admin } = useAuth();
  const isMaster = admin?.role === 'master';
  const [restoringId, setRestoringId] = useState<number | null>(null);
  const [activeTab, setActiveTab] = useState<'events' | 'summary'>('events');
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);
  const [summary, setSummary] = useState<ConnectionSummary | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(false);
  const [summaryDate, setSummaryDate] = useState(formatDateInputLocal(new Date()));

  const [search, setSearch] = useState('');            // input value (updates per keystroke)
  const [searchQuery, setSearchQuery] = useState('');  // debounced value that drives fetches
  const searchTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [filterEventType, setFilterEventType] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('');

  const defaultFrom = () => {
    const d = new Date();
    d.setDate(d.getDate() - 30);
    return formatDateInputLocal(d);
  };
  const [fromDate, setFromDate] = useState(defaultFrom());
  const [toDate, setToDate] = useState(formatDateInputLocal(new Date()));

  const esc = (v: string | null | undefined): string =>
    (v ?? '—').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  const buildExportParams = (ticket: string) => {
    const params = new URLSearchParams({ token: ticket });
    if (filterEventType) params.set('event_type', CATEGORY_TO_EVENTS[filterEventType] ?? filterEventType);
    if (filterSeverity) params.set('severity', filterSeverity);
    if (searchQuery.trim()) params.set('search', searchQuery.trim());
    if (fromDate) params.set('from_date', fromDate);
    if (toDate) params.set('to_date', toDate);
    return params;
  };

  const handleExportCsv = async () => {
    try {
      const res = await client.get('/api/logs/export-ticket');
      window.open(`${API_URL}/api/logs/export.csv?${buildExportParams(res.data.ticket).toString()}`, '_blank');
    } catch { /* silent — auth errors handled by axios interceptor */ }
  };

  const handleExportXlsx = async () => {
    try {
      const res = await client.get('/api/logs/export-ticket');
      window.open(`${API_URL}/api/logs/export.xlsx?${buildExportParams(res.data.ticket).toString()}`, '_blank');
    } catch { /* silent */ }
  };

  const handleExportPdf = () => {
    const win = window.open('', '_blank');
    if (!win) return;
    const rows = logs.map(log => `
      <tr>
        <td>${new Date(log.timestamp).toLocaleString('tr-TR')}</td>
        <td>${esc(EVENT_LABELS[log.event_type] ?? log.event_type)}</td>
        <td class="sev-${esc(log.severity)}">${esc(log.severity)}</td>
        <td>${esc(log.actor)}</td>
        <td>${esc(log.device_name)}</td>
        <td>${esc(log.ip_address)}</td>
        <td>${esc(formatLogDetails(log))}</td>
      </tr>`).join('');
    win.document.write(`<!DOCTYPE html><html lang="tr"><head>
      <meta charset="UTF-8">
      <title>${esc(BRAND)} — Sistem Günlükleri</title>
      <style>
        body { font-family: Arial, sans-serif; font-size: 11px; margin: 20px; color: #111; }
        h2 { font-size: 15px; margin-bottom: 4px; }
        p { font-size: 10px; color: #666; margin-bottom: 12px; }
        table { border-collapse: collapse; width: 100%; }
        th { background: #1e293b; color: #06b6d4; padding: 6px 8px; text-align: left; font-size: 10px; }
        td { border-bottom: 1px solid #e5e7eb; padding: 5px 8px; vertical-align: top; }
        tr:nth-child(even) td { background: #f9fafb; }
        .sev-INFO { color: #0891b2; font-weight: bold; }
        .sev-WARNING { color: #d97706; font-weight: bold; }
        .sev-ERROR { color: #dc2626; font-weight: bold; }
        @media print { body { margin: 10px; } }
      </style>
    </head><body>
      <h2>${esc(BRAND)} — Sistem Günlükleri</h2>
      <p>Dışa aktarma tarihi: ${new Date().toLocaleString('tr-TR')} — ${logs.length} kayıt (mevcut sayfa)</p>
      <table>
        <thead><tr>
          <th>Zaman</th><th>Olay</th><th>Önem</th><th>Aktör</th><th>Cihaz</th><th>IP Adresi</th><th>Detay</th>
        </tr></thead>
        <tbody>${rows}</tbody>
      </table>
      <script>window.onload = () => { window.print(); }</script>
    </body></html>`);
    win.document.close();
  };

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    try {
      const params: Record<string, string | number> = {
        limit: PAGE_LIMIT,
        offset: page * PAGE_LIMIT,
      };
      if (filterEventType) params.event_type = CATEGORY_TO_EVENTS[filterEventType] ?? filterEventType;
      if (filterSeverity) params.severity = filterSeverity;
      if (searchQuery.trim()) params.search = searchQuery.trim();
      if (fromDate) params.from_date = fromDate;
      if (toDate) params.to_date = toDate;

      const res = await client.get('/api/logs', { params });
      setLogs(res.data.logs);
      setTotal(res.data.total);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, [page, filterEventType, filterSeverity, searchQuery, fromDate, toDate]);

  const handleRollback = async (log: LogEntry) => {
    const label = EVENT_LABELS[log.event_type] ?? log.event_type;
    if (!window.confirm(`Bu ACL değişikliğini geri almak istediğinize emin misiniz?\n\n${label}\n\nFirewall anında güncellenecektir.`)) return;
    setRestoringId(log.id);
    try {
      const res = await client.post('/api/groups/rules/restore', { log_id: log.id });
      await fetchLogs();
      alert(res.data?.message || 'Değişiklik geri alındı.');
    } catch (err: unknown) {
      alert(apiError(err, 'Geri alma başarısız oldu.'));
    } finally {
      setRestoringId(null);
    }
  };

  const fetchConnectionSummary = useCallback(async () => {
    if (!summaryDate) {
      setSummary(null);
      return;
    }
    setSummaryLoading(true);
    try {
      const res = await client.get('/api/logs/connection-summary', { params: { day: summaryDate } });
      setSummary(res.data);
    } catch (e) {
      console.error(e);
    } finally {
      setSummaryLoading(false);
    }
  }, [summaryDate]);

  useEffect(() => {
    if (activeTab === 'events') fetchLogs();
  }, [activeTab, fetchLogs]);

  useEffect(() => {
    if (activeTab === 'summary') fetchConnectionSummary();
  }, [activeTab, fetchConnectionSummary]);

  const handleFilterChange = () => {
    setPage(0);
  };

  const totalPages = Math.ceil(total / PAGE_LIMIT);

  return (
    <Layout currentView={currentView} onViewChange={onViewChange} role="admin">
      <div className="page-header">
        <div className="page-title-area">
          <h1>Sistem Günlükleri</h1>
          <p>Kimlik doğrulama, cihaz ve VPN bağlantı olaylarını izleyin.</p>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          {activeTab === 'events' && (
            <>
              <button className="btn btn-secondary" onClick={handleExportCsv} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <Download size={15} />
                CSV
              </button>
              <button className="btn btn-secondary" onClick={handleExportXlsx} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <FileSpreadsheet size={15} />
                Excel
              </button>
              <button className="btn btn-secondary" onClick={handleExportPdf} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <FileText size={15} />
                PDF
              </button>
            </>
          )}
          <button
            className="btn btn-secondary"
            onClick={activeTab === 'events' ? fetchLogs : fetchConnectionSummary}
            disabled={activeTab === 'events' ? loading : summaryLoading}
            style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}
          >
            <RefreshCw size={15} className={(activeTab === 'events' ? loading : summaryLoading) ? 'animate-spin' : ''} />
            Yenile
          </button>
        </div>
      </div>

      <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem', flexWrap: 'wrap' }}>
        <button
          className={`btn ${activeTab === 'events' ? 'btn-accent' : 'btn-secondary'}`}
          onClick={() => setActiveTab('events')}
          style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}
        >
          <FileText size={15} />
          Olay Günlüğü
        </button>
        <button
          className={`btn ${activeTab === 'summary' ? 'btn-accent' : 'btn-secondary'}`}
          onClick={() => setActiveTab('summary')}
          style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}
        >
          <CalendarDays size={15} />
          Günlük Bağlantı Özeti
        </button>
      </div>

      {/* Filters */}
      {activeTab === 'events' ? (
      <div className="glass-card" style={{ padding: '1rem 1.25rem', marginBottom: '1.25rem', display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
        <div style={{ position: 'relative', flex: '1', minWidth: '180px' }}>
          <Search size={15} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
          <input
            className="form-input"
            style={{ paddingLeft: '2rem', height: '36px', fontSize: '0.85rem' }}
            placeholder="Aktör, cihaz veya detay ara..."
            value={search}
            onChange={e => {
              const val = e.target.value;
              setSearch(val);
              if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
              searchTimerRef.current = setTimeout(() => {
                setPage(0);
                setSearchQuery(val);
              }, 350);
            }}
          />
        </div>

        <div style={{ width: '200px' }}>
          <Select
            value={filterEventType}
            onChange={v => { setFilterEventType(v); handleFilterChange(); }}
            placeholder="Tüm Olaylar"
            options={CATEGORY_OPTIONS}
          />
        </div>

        <div style={{ width: '165px' }}>
          <Select
            value={filterSeverity}
            onChange={v => { setFilterSeverity(v); handleFilterChange(); }}
            placeholder="ALL"
            options={[
              { value: 'INFO', label: 'INFO' },
              { value: 'WARNING', label: 'WARNING' },
              { value: 'ERROR', label: 'ERROR' },
            ]}
          />
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
          <input
            type="date"
            className="form-input"
            style={{ height: '36px', fontSize: '0.83rem', width: '140px' }}
            value={fromDate}
            onChange={e => { setFromDate(e.target.value); handleFilterChange(); }}
          />
          <span style={{ color: 'var(--text-muted)', fontSize: '0.82rem' }}>—</span>
          <input
            type="date"
            className="form-input"
            style={{ height: '36px', fontSize: '0.83rem', width: '140px' }}
            value={toDate}
            onChange={e => { setToDate(e.target.value); handleFilterChange(); }}
          />
          <button
            className="btn btn-secondary"
            style={{ height: '36px', fontSize: '0.8rem', padding: '0 0.75rem', whiteSpace: 'nowrap' }}
            onClick={() => { setFromDate(''); setToDate(''); handleFilterChange(); }}
            title="Tüm zamanları göster"
          >
            Tümü
          </button>
        </div>

        <span style={{ fontSize: '0.82rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
          {total} kayıt
        </span>
      </div>
      ) : (
      <div className="glass-card" style={{ padding: '1rem 1.25rem', marginBottom: '1.25rem', display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
        <CalendarDays size={16} style={{ color: 'var(--accent)' }} />
        <input
          type="date"
          className="form-input"
          style={{ height: '36px', fontSize: '0.83rem', width: '150px' }}
          value={summaryDate}
          onChange={e => setSummaryDate(e.target.value)}
        />
        <span style={{ fontSize: '0.82rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
          {summary ? `${summary.total_users} kullanıcı, ${summary.total_devices} cihaz, ${summary.total_connections} bağlantı` : 'Özet'}
        </span>
      </div>
      )}

      {/* Table */}
      {activeTab === 'events' ? (
      <div className="glass-card">
        <div className="table-container">
          <table className="premium-table">
            <thead>
              <tr>
                <th>Zaman</th>
                <th>Olay</th>
                <th>Önem</th>
                <th>Aktör</th>
                <th>Cihaz</th>
                <th>IP Adresi</th>
                <th>Detay</th>
                {isMaster && <th>İşlem</th>}
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={isMaster ? 8 : 7} style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-muted)' }}>
                    <RefreshCw className="animate-spin" size={20} style={{ margin: '0 auto' }} />
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={isMaster ? 8 : 7} style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-muted)' }}>
                    Kayıt bulunamadı.
                  </td>
                </tr>
              ) : logs.map(log => (
                <tr key={log.id}>
                  <td style={{ fontFamily: 'monospace', fontSize: '0.8rem', whiteSpace: 'nowrap', color: 'var(--text-secondary)' }}>
                    {formatTimestamp(log.timestamp)}
                  </td>
                  <td>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.82rem', fontWeight: 600 }}>
                      {EVENT_ICONS[log.event_type] ?? null}
                      {EVENT_LABELS[log.event_type] ?? log.event_type}
                    </span>
                  </td>
                  <td>
                    <span style={{
                      display: 'inline-block',
                      padding: '0.15rem 0.55rem',
                      borderRadius: '6px',
                      fontSize: '0.75rem',
                      fontWeight: 700,
                      letterSpacing: '0.03em',
                      ...(SEVERITY_STYLE[log.severity] ?? SEVERITY_STYLE.INFO),
                    }}>
                      {log.severity}
                    </span>
                  </td>
                  <td style={{ fontSize: '0.83rem' }}>
                    {log.user_full_name ? (
                      <>
                        <div style={{ fontWeight: 600 }}>{log.user_full_name}</div>
                        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{log.actor}</div>
                      </>
                    ) : (
                      log.actor ?? '—'
                    )}
                  </td>
                  <td style={{ fontSize: '0.83rem', color: 'var(--accent)' }}>{log.device_name ?? '—'}</td>
                  <td style={{ fontFamily: 'monospace', fontSize: '0.78rem', color: 'var(--text-secondary)' }}>{log.ip_address ?? '—'}</td>
                  <td
                    style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', maxWidth: '360px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                    title={log.details || undefined}
                  >
                    {formatLogDetails(log)}
                  </td>
                  {isMaster && (
                    <td style={{ whiteSpace: 'nowrap' }}>
                      {RESTORABLE_EVENTS.has(log.event_type) ? (
                        <button
                          className="btn btn-secondary"
                          style={{ padding: '0.25rem 0.55rem', fontSize: '0.75rem', display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}
                          disabled={restoringId === log.id}
                          onClick={() => handleRollback(log)}
                          title="Bu ACL değişikliğini geri al"
                        >
                          {restoringId === log.id ? <RefreshCw size={13} className="animate-spin" /> : <Undo2 size={13} />}
                          Geri Al
                        </button>
                      ) : (
                        <span style={{ color: 'var(--text-muted)' }}>—</span>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {totalPages > 1 && (
          <div style={{ display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: '0.5rem', padding: '1rem 0 0' }}>
            <button
              className="btn btn-secondary"
              style={{ padding: '0.3rem 0.6rem' }}
              disabled={page === 0}
              onClick={() => setPage(p => p - 1)}
            >
              <ChevronLeft size={16} />
            </button>
            <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
              {page + 1} / {totalPages}
            </span>
            <button
              className="btn btn-secondary"
              style={{ padding: '0.3rem 0.6rem' }}
              disabled={page >= totalPages - 1}
              onClick={() => setPage(p => p + 1)}
            >
              <ChevronRight size={16} />
            </button>
          </div>
        )}
      </div>
      ) : (
      <div className="glass-card">
        {summaryLoading ? (
          <div style={{ display: 'flex', justifyContent: 'center', padding: '3rem', color: 'var(--text-muted)' }}>
            <RefreshCw className="animate-spin" size={22} />
          </div>
        ) : !summary || summary.rows.length === 0 ? (
          <div style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-muted)' }}>
            Seçilen gün için bağlantı özeti yok.
          </div>
        ) : (
          <>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '0.75rem', padding: '1rem 1rem 0' }}>
              <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.85rem' }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Kullanıcı</div>
                <div style={{ fontSize: '1.25rem', fontWeight: 700 }}>{summary.total_users}</div>
              </div>
              <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.85rem' }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Cihaz</div>
                <div style={{ fontSize: '1.25rem', fontWeight: 700 }}>{summary.total_devices}</div>
              </div>
              <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.85rem' }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Bağlantı</div>
                <div style={{ fontSize: '1.25rem', fontWeight: 700 }}>{summary.total_connections}</div>
              </div>
              <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.85rem' }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Toplam Trafik</div>
                <div style={{ fontSize: '1.25rem', fontWeight: 700 }}>{formatBytes(summary.total_bytes)}</div>
                <div style={{ display: 'flex', gap: '0.7rem', marginTop: '0.15rem', fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                  <span>↓ {formatBytes(summary.rx_bytes)}</span>
                  <span>↑ {formatBytes(summary.tx_bytes)}</span>
                </div>
              </div>
            </div>

            <div className="table-container" style={{ marginTop: '1rem' }}>
              <table className="premium-table">
                <thead>
                  <tr>
                    <th>Kullanıcı</th>
                    <th>Cihaz</th>
                    <th>Bağlantı</th>
                    <th>Trafik</th>
                    <th>Son Görülme</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.rows.map(row => (
                    <tr key={`${row.device_id}-${row.device_username}`}>
                      <td style={{ fontSize: '0.83rem', wordBreak: 'break-all' }}>
                        {row.user_full_name ? (
                          <>
                            <div style={{ fontWeight: 600 }}>{row.user_full_name}</div>
                            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{row.user_email}</div>
                          </>
                        ) : (
                          row.user_email ?? '—'
                        )}
                      </td>
                      <td>
                        <div style={{ color: 'var(--accent)', fontWeight: 600, fontSize: '0.84rem' }}>{row.device_name}</div>
                        <div style={{ color: 'var(--text-muted)', fontSize: '0.72rem', fontFamily: 'monospace', marginTop: '0.1rem' }}>{row.device_username}</div>
                      </td>
                      <td style={{ fontWeight: 700, whiteSpace: 'nowrap' }}>{row.connection_count} kez</td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ fontWeight: 700 }}>{formatBytes(row.total_bytes)}</div>
                        <div style={{ display: 'flex', gap: '0.65rem', color: 'var(--text-muted)', fontSize: '0.72rem', marginTop: '0.1rem' }}>
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.2rem' }}><ArrowDown size={11} />{formatBytes(row.rx_bytes)}</span>
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.2rem' }}><ArrowUp size={11} />{formatBytes(row.tx_bytes)}</span>
                        </div>
                      </td>
                      <td style={{ fontFamily: 'monospace', fontSize: '0.78rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                        {row.last_seen_at ? formatTimestamp(row.last_seen_at) : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
      )}
    </Layout>
  );
};

export default Logs;
