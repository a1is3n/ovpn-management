import React, { useState, useEffect } from 'react';
import Layout from '../components/Layout';
import Badge from '../components/Badge';
import client, { apiError } from '../api/client';
import { useAuth } from '../contexts/AuthContext';
import {
  Shield,
  Globe,
  Plus,
  Trash2,
  Terminal,
  RefreshCw,
  AlertCircle,
  X,
  ShieldCheck,
  Lock,
  Pencil,
  ToggleLeft,
  ToggleRight,
  Crosshair,
  CheckCircle2,
  XCircle,
  ChevronRight,
} from 'lucide-react';

interface AclRule {
  id: number;
  group_id: number | null;
  target_network: string;
  action: string;
  priority: number;
  port: number | null;
  port_spec: string | null;
  protocol: string | null;
  is_active: boolean;
  description: string | null;
}

interface Group {
  id: number;
  name: string;
  description: string | null;
  created_at: string;
  acl_rules: AclRule[];
}

// ── Policy simulator types ────────────────────────────────────────────────────
interface SimDeviceOption {
  id: number;
  label: string;
}

interface SimUserDevice {
  id: number;
  name: string;
  assigned_ip: string;
}

interface SimUserSummary {
  email: string;
  group?: { name?: string | null } | null;
  groups?: { name?: string | null }[];
  devices?: SimUserDevice[];
}

interface SimTraceEntry {
  scope: string;
  target_network: string;
  action: string;
  port_spec?: string | null;
  port?: number | null;
  protocol?: string | null;
  priority?: number;
  description?: string | null;
  matched?: boolean;
}

interface SimResult {
  allowed: boolean;
  decision: string;
  reason: string;
  device_name: string;
  device_username: string;
  device_ip: string;
  user_email: string | null;
  group_name: string | null;
  dest_ip: string;
  port: number | null;
  protocol: string | null;
  matched_rule: SimTraceEntry | null;
  trace: SimTraceEntry[];
}

interface AclHistoryEntry {
  id: number;
  timestamp: string;
  event_type: string;
  severity: string;
  actor: string | null;
  device_name: string | null;
  details: string | null;
}

interface AdminPageProps {
  currentView: string;
  onViewChange: (view: string) => void;
}

const nftGroupSlug = (name: string) => name.toLowerCase().replace(/[^a-z0-9_]/g, '_').replace(/^_+|_+$/g, '') || 'group';
const nftSetName = (group: Group) => `group_g${group.id}_${nftGroupSlug(group.name)}`;
const nftChainName = (group: Group) => `chain_${nftSetName(group)}`;
const rulePortSpec = (rule: { port_spec?: string | null; port?: number | null }) => rule.port_spec || (rule.port ? String(rule.port) : '');
const ACL_EVENTS = 'ACL_GROUP_CREATE,ACL_GROUP_UPDATE,ACL_GROUP_DELETE,ACL_RULE_CREATE,ACL_RULE_UPDATE,ACL_RULE_TOGGLE,ACL_RULE_DELETE,ACL_RULE_RESTORE';
const ACL_EVENT_LABELS: Record<string, string> = {
  ACL_GROUP_CREATE: 'Profil oluşturuldu',
  ACL_GROUP_UPDATE: 'Profil güncellendi',
  ACL_GROUP_DELETE: 'Profil silindi',
  ACL_RULE_CREATE: 'Kural eklendi',
  ACL_RULE_UPDATE: 'Kural güncellendi',
  ACL_RULE_TOGGLE: 'Kural aç/kapa',
  ACL_RULE_DELETE: 'Kural silindi',
  ACL_RULE_RESTORE: 'Kural geri alındı',
};

const formatAclTimestamp = (iso: string) =>
  new Date(iso).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'medium' });

const aclSummary = (details: string | null): string => {
  if (!details) return 'Detay yok';
  try {
    const parsed = JSON.parse(details);
    // Restore audit entries carry the rule under restored/removed instead of before/after.
    const snap = parsed.after ?? parsed.before ?? parsed.restored ?? parsed.removed ?? {};
    const groupName = parsed.after?.name ?? parsed.before?.name;
    if (groupName) return `Profil: ${groupName}`;
    const network = snap.target_network ? `Ağ: ${snap.target_network}` : null;
    const action = snap.action ? `Karar: ${String(snap.action).toUpperCase()}` : null;
    const port = snap.port_spec ? `Port: ${snap.port_spec}` : null;
    return [network, action, port].filter(Boolean).join(' · ') || 'Kural detayı kaydedildi';
  } catch {
    return details;
  }
};

// ── RuleTable ─────────────────────────────────────────────────────────────────
// Defined outside Groups so React never remounts it on a parent re-render.
interface RuleTableProps {
  rules: AclRule[];
  emptyText: string;
  isMaster: boolean;
  onToggle: (ruleId: number) => void;
  onEdit: (rule: AclRule) => void;
  onDelete: (ruleId: number) => void;
}

const RuleTable: React.FC<RuleTableProps> = ({ rules, emptyText, isMaster, onToggle, onEdit, onDelete }) => (
  <div className="table-container">
    <table className="premium-table" style={{ fontSize: '0.9rem' }}>
      <thead>
        <tr>
          <th>Öncelik</th>
          <th>Hedef Network (CIDR)</th>
          <th>Port</th>
          <th>Protokol</th>
          <th>Erişim</th>
          <th>Durum</th>
          {isMaster && <th style={{ textAlign: 'right' }}>İşlemler</th>}
        </tr>
      </thead>
      <tbody>
        {rules.length > 0 ? (
          rules.map((rule) => (
            <tr
              key={rule.id}
              style={{ opacity: rule.is_active ? 1 : 0.45, transition: 'opacity 0.2s' }}
            >
              <td style={{ fontFamily: 'monospace', fontWeight: 500 }}>{rule.priority}</td>
              <td>
                <div style={{ fontFamily: 'monospace', color: 'var(--text-primary)', fontWeight: 600 }}>
                  {rule.target_network}
                </div>
                {/* Why the rule exists — the soft "açıklama yok" nudges filling in older rules. */}
                <div style={{ fontSize: '0.78rem', marginTop: '0.15rem', color: rule.description ? 'var(--text-secondary)' : 'var(--text-muted)', fontStyle: rule.description ? 'normal' : 'italic', whiteSpace: 'normal', wordBreak: 'break-word' }}>
                  {rule.description || 'açıklama yok'}
                </div>
              </td>
              <td style={{ fontFamily: 'monospace', color: 'var(--accent)' }}>
                {rulePortSpec(rule) || <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>tümü</span>}
              </td>
              <td style={{ fontFamily: 'monospace', fontSize: '0.82rem' }}>
                {rulePortSpec(rule)
                  ? (rule.protocol ? rule.protocol.toUpperCase() : 'TCP+UDP')
                  : <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>—</span>}
              </td>
              <td>
                <Badge variant={rule.action === 'ALLOW' ? 'success' : 'danger'}>
                  {rule.action === 'ALLOW' ? 'ALLOW' : 'DENY'}
                </Badge>
              </td>
              <td>
                {rule.is_active
                  ? <span style={{ fontSize: '0.78rem', color: '#10b981', fontWeight: 600 }}>Aktif</span>
                  : <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>Devre dışı</span>}
              </td>
              {isMaster && (
                <td style={{ textAlign: 'right' }}>
                  <div style={{ display: 'flex', gap: '0.4rem', justifyContent: 'flex-end' }}>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: '0.3rem 0.5rem', borderRadius: '6px' }}
                      onClick={() => onToggle(rule.id)}
                      title={rule.is_active ? 'Devre dışı bırak' : 'Etkinleştir'}
                    >
                      {rule.is_active
                        ? <ToggleRight size={15} style={{ color: '#10b981' }} />
                        : <ToggleLeft size={15} style={{ color: 'var(--text-muted)' }} />}
                    </button>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: '0.3rem 0.5rem', borderRadius: '6px' }}
                      onClick={() => onEdit(rule)}
                      title="Düzenle"
                    >
                      <Pencil size={13} />
                    </button>
                    <button
                      className="btn btn-danger"
                      style={{ padding: '0.3rem 0.5rem', borderRadius: '6px' }}
                      onClick={() => onDelete(rule.id)}
                      title="Sil"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </td>
              )}
            </tr>
          ))
        ) : (
          <tr>
            <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '1.5rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.35rem', fontSize: '0.85rem' }}>
                <AlertCircle size={14} />
                {emptyText}
              </div>
            </td>
          </tr>
        )}
      </tbody>
    </table>
  </div>
);

const Groups: React.FC<AdminPageProps> = ({ currentView, onViewChange }) => {
  const { admin } = useAuth();
  const isMaster = admin?.role === 'master';
  const [groups, setGroups] = useState<Group[]>([]);
  const [globalRules, setGlobalRules] = useState<AclRule[]>([]);
  const [firewallRuleset, setFirewallRuleset] = useState<string[]>([]);
  const [aclHistory, setAclHistory] = useState<AclHistoryEntry[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  // Policy simulator
  const [simDevices, setSimDevices] = useState<SimDeviceOption[]>([]);
  const [simDeviceId, setSimDeviceId] = useState<string>('');
  const [simDestIp, setSimDestIp] = useState<string>('');
  const [simPort, setSimPort] = useState<string>('');
  const [simProto, setSimProto] = useState<string>('');
  const [simResult, setSimResult] = useState<SimResult | null>(null);
  const [simError, setSimError] = useState<string>('');
  const [simLoading, setSimLoading] = useState<boolean>(false);
  const [simTraceOpen, setSimTraceOpen] = useState<boolean>(false);

  // Modals
  const [showAddGroupModal, setShowAddGroupModal] = useState<boolean>(false);
  const [showAddRuleModal, setShowAddRuleModal] = useState<boolean>(false);

  // Add Group forms
  const [groupName, setGroupName] = useState<string>('');
  const [groupDesc, setGroupDesc] = useState<string>('');
  const [editingGroupId, setEditingGroupId] = useState<number | null>(null);

  // Add/Edit Rule forms
  const [selectedGroupId, setSelectedGroupId] = useState<number | null>(null); // null = global
  const [targetNetwork, setTargetNetwork] = useState<string>('');
  const [action, setAction] = useState<string>('ALLOW');
  const [priority, setPriority] = useState<number>(100);
  const [port, setPort] = useState<string>('');
  const [protocol, setProtocol] = useState<string>('');
  const [ruleDesc, setRuleDesc] = useState<string>('');
  const [editingRuleId, setEditingRuleId] = useState<number | null>(null);
  // Preserved across an edit so saving a rule doesn't reset its enabled/disabled
  // state (the modal has no is_active control; /toggle owns that flag).
  const [editingRuleActive, setEditingRuleActive] = useState<boolean>(true);
  const [ruleModalTitle, setRuleModalTitle] = useState<string>('');

  const loadData = async () => {
    setIsLoading(true);
    try {
      const [groupsRes, globalRes, rulesetRes, historyRes, usersRes] = await Promise.all([
        client.get('/api/groups'),
        client.get('/api/groups/rules/global'),
        client.get('/api/groups/firewall/ruleset'),
        client.get('/api/logs', { params: { event_type: ACL_EVENTS, limit: 10, offset: 0 } }),
        client.get('/api/users', { params: { limit: 100, offset: 0 } }),
      ]);
      setGroups(groupsRes.data);
      setGlobalRules(globalRes.data);
      setFirewallRuleset(rulesetRes.data);
      setAclHistory(historyRes.data.logs ?? []);

      // Flatten users → devices for the simulator's device picker.
      const users: SimUserSummary[] = [...(usersRes.data.items ?? [])];
      const totalUsers = Number(usersRes.data.total ?? users.length);
      for (let offset = users.length; offset < totalUsers; offset += 100) {
        const page = await client.get('/api/users', { params: { limit: 100, offset } });
        users.push(...(page.data.items ?? []));
      }
      const opts: SimDeviceOption[] = [];
      for (const u of users) {
        for (const d of u.devices ?? []) {
          const profileNames = u.groups?.length ? u.groups.map(g => g.name).filter(Boolean).join(', ') : u.group?.name;
          const grp = profileNames ? ` · ${profileNames}` : ' · profilsiz';
          opts.push({ id: d.id, label: `${u.email} — ${d.name} (${d.assigned_ip})${grp}` });
        }
      }
      setSimDevices(opts);
    } catch (err: unknown) {
      console.error(err);
    } finally {
      setIsLoading(false);
    }
  };

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!simDeviceId || !simDestIp.trim()) return;
    setSimLoading(true);
    setSimError('');
    setSimResult(null);
    try {
      const res = await client.post('/api/groups/simulate', {
        device_id: Number(simDeviceId),
        dest_ip: simDestIp.trim(),
        port: simPort ? Number(simPort) : null,
        protocol: simPort ? (simProto || null) : null,
      });
      setSimResult(res.data);
      setSimTraceOpen(false);
    } catch (err: unknown) {
      setSimError(apiError(err, 'Simülasyon çalıştırılamadı.'));
    } finally {
      setSimLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const openAddGroupModal = () => {
    setEditingGroupId(null);
    setGroupName('');
    setGroupDesc('');
    setShowAddGroupModal(true);
  };

  const openEditGroupModal = (group: Group) => {
    setEditingGroupId(group.id);
    setGroupName(group.name);
    setGroupDesc(group.description || '');
    setShowAddGroupModal(true);
  };

  const closeGroupModal = () => {
    setShowAddGroupModal(false);
    setEditingGroupId(null);
    setGroupName('');
    setGroupDesc('');
  };

  const handleSaveGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    try {
      const payload = { name: groupName.trim(), description: groupDesc.trim() || null };
      if (editingGroupId) {
        await client.patch(`/api/groups/${editingGroupId}`, payload);
      } else {
        await client.post('/api/groups', payload);
      }
      await loadData();
      closeGroupModal();
    } catch (err: unknown) {
      alert(apiError(err, 'Profil kaydedilemedi.'));
    } finally {
      setIsLoading(false);
    }
  };

  const handleDeleteGroup = async (groupId: number) => {
    if (!window.confirm('Bu grubu tamamen silmek istediğinizden emin misiniz? Gruba ait tüm ACL kuralları ve firewall setleri temizlenecektir.')) return;
    try {
      await client.delete(`/api/groups/${groupId}`);
      await loadData();
    } catch (err: unknown) {
      alert(apiError(err, 'Profil silinemedi.'));
    }
  };

  const openAddRuleModal = (groupId: number | null, title: string) => {
    setEditingRuleId(null);
    setEditingRuleActive(true);
    setSelectedGroupId(groupId);
    setTargetNetwork('');
    setAction('ALLOW');
    setPriority(100);
    setPort('');
    setProtocol('');
    setRuleDesc('');
    setRuleModalTitle(title);
    setShowAddRuleModal(true);
  };

  const openEditRuleModal = (rule: AclRule) => {
    setEditingRuleId(rule.id);
    setEditingRuleActive(rule.is_active);
    setSelectedGroupId(rule.group_id);
    setTargetNetwork(rule.target_network);
    setAction(rule.action);
    setPriority(rule.priority);
    setPort(rulePortSpec(rule));
    setProtocol(rule.protocol ?? '');
    setRuleDesc(rule.description ?? '');
    setRuleModalTitle(rule.group_id === null ? 'Genel Kural Düzenle' : 'ACL Kuralı Düzenle');
    setShowAddRuleModal(true);
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    const payload = {
      group_id: selectedGroupId,
      target_network: targetNetwork.trim(),
      action,
      priority,
      port_spec: port.trim() || null,
      protocol: protocol || null,
      description: ruleDesc.trim() || null,
      // Preserve the rule's current enabled state on edit; new rules start active.
      is_active: editingRuleId ? editingRuleActive : true,
    };
    try {
      if (editingRuleId) {
        await client.patch(`/api/groups/rules/${editingRuleId}`, payload);
      } else {
        await client.post('/api/groups/rules', payload);
      }
      await loadData();
      setShowAddRuleModal(false);
    } catch (err: unknown) {
      alert(apiError(err, 'Kural kaydedilemedi.'));
    } finally {
      setIsLoading(false);
    }
  };

  const handleToggleRule = async (ruleId: number) => {
    try {
      await client.patch(`/api/groups/rules/${ruleId}/toggle`);
      await loadData();
    } catch (err: unknown) {
      alert(apiError(err, 'Kural durumu değiştirilemedi.'));
    }
  };

  const handleDeleteRule = async (ruleId: number) => {
    if (!window.confirm('Bu ACL kuralını kaldırmak istediğinizden emin misiniz? Firewall anında güncellenecektir.')) return;
    try {
      await client.delete(`/api/groups/rules/${ruleId}`);
      await loadData();
    } catch (err: unknown) {
      alert(apiError(err, 'Kural silinemedi.'));
    }
  };

  const handleRefreshFirewall = async () => {
    try {
      const [rulesetRes, historyRes] = await Promise.all([
        client.get('/api/groups/firewall/ruleset'),
        client.get('/api/logs', { params: { event_type: ACL_EVENTS, limit: 10, offset: 0 } }),
      ]);
      setFirewallRuleset(rulesetRes.data);
      setAclHistory(historyRes.data.logs ?? []);
    } catch (err: unknown) {
      console.error(err);
    }
  };

  if (isLoading && groups.length === 0 && globalRules.length === 0) {
    return (
      <Layout currentView={currentView} onViewChange={onViewChange} role="admin">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '50vh' }}>
          <RefreshCw className="animate-spin text-accent" size={32} />
        </div>
      </Layout>
    );
  }

  return (
    <Layout currentView={currentView} onViewChange={onViewChange} role="admin">
      <div className="page-header">
        <div className="page-title-area">
          <h1>Erişim Profilleri ve ACL Kuralları</h1>
          <p>Kullanıcı erişim profilleri tanımlayın ve nftables tabanlı sub-network kısıtlamalarını yönetin.</p>
        </div>
        {isMaster ? (
          <button className="btn btn-primary" onClick={openAddGroupModal}>
            <Plus size={18} /> Yeni Profil Oluştur
          </button>
        ) : (
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.8rem', color: 'var(--text-muted)', background: 'rgba(255,255,255,0.04)', padding: '0.5rem 1rem', borderRadius: '8px', border: '1px solid var(--border)' }}>
            <Lock size={13} /> Salt okunur görünüm
          </div>
        )}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '2rem' }}>

        {/* ── Policy Simulator Card ────────────────────────────────────── */}
        <div className="glass-card">
          <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '1.25rem', marginBottom: '1.25rem' }}>
            <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.35rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
              <Crosshair size={20} className="text-accent" />
              ACL Politika Simülatörü
            </h2>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
              Bir cihazın belirli bir IP:port'a erişip erişemeyeceğini, kuralları <strong>uygulamadan</strong> test edin.
              Firewall'ın kurulduğu aynı kural seti ve sırasıyla değerlendirilir — sonuç çekirdeğin vereceği kararla birebir aynıdır.
            </p>
          </div>

          <form onSubmit={handleSimulate}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '0.75rem', alignItems: 'end' }}>
              <div className="form-group" style={{ margin: 0, minWidth: 0 }}>
                <label className="form-label">Cihaz</label>
                <select className="form-select" value={simDeviceId} onChange={(e) => setSimDeviceId(e.target.value)} required>
                  <option value="">Cihaz seçin…</option>
                  {simDevices.map((d) => (
                    <option key={d.id} value={d.id}>{d.label}</option>
                  ))}
                </select>
              </div>
              <div className="form-group" style={{ margin: 0, minWidth: 0 }}>
                <label className="form-label">Hedef IP</label>
                <input type="text" className="form-input" placeholder="örn: 10.20.0.5" value={simDestIp} onChange={(e) => setSimDestIp(e.target.value)} required />
              </div>
              <div className="form-group" style={{ margin: 0, minWidth: 0 }}>
                <label className="form-label">Port</label>
                <input type="number" className="form-input" placeholder="ops." min={1} max={65535} value={simPort} onChange={(e) => setSimPort(e.target.value)} />
              </div>
              <div className="form-group" style={{ margin: 0, minWidth: 0 }}>
                <label className="form-label">Protokol</label>
                <select className="form-select" value={simProto} onChange={(e) => setSimProto(e.target.value)} disabled={!simPort}>
                  <option value="">Herhangi</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </div>
              <button type="submit" className="btn btn-primary" disabled={simLoading || !simDeviceId || !simDestIp.trim()} style={{ whiteSpace: 'nowrap', width: '100%', justifyContent: 'center' }}>
                {simLoading ? <RefreshCw size={16} className="animate-spin" /> : <Crosshair size={16} />} Simüle Et
              </button>
            </div>
          </form>

          {simError && (
            <div style={{ marginTop: '1rem', background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)', borderRadius: '8px', padding: '0.65rem 1rem', fontSize: '0.85rem', color: '#fca5a5', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <AlertCircle size={14} /> {simError}
            </div>
          )}

          {simResult && (
            <div style={{ marginTop: '1.25rem', border: `1px solid ${simResult.allowed ? 'rgba(16,185,129,0.35)' : 'rgba(239,68,68,0.35)'}`, borderRadius: '12px', overflow: 'hidden' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', padding: '1rem 1.25rem', background: simResult.allowed ? 'rgba(16,185,129,0.1)' : 'rgba(239,68,68,0.1)' }}>
                {simResult.allowed
                  ? <CheckCircle2 size={26} style={{ color: '#10b981', flexShrink: 0 }} />
                  : <XCircle size={26} style={{ color: '#ef4444', flexShrink: 0 }} />}
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 700, fontSize: '1.05rem', color: simResult.allowed ? '#10b981' : '#ef4444' }}>
                    {simResult.allowed ? 'ERİŞEBİLİR (ACCEPT)' : 'ERİŞEMEZ (REJECT)'}
                  </div>
                  <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginTop: '0.15rem' }}>{simResult.reason}</div>
                </div>
              </div>

              <div style={{ padding: '1rem 1.25rem', fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                <div style={{ fontFamily: 'monospace', marginBottom: '0.6rem', wordBreak: 'break-all' }}>
                  {simResult.device_name} <span style={{ color: 'var(--text-muted)' }}>({simResult.device_ip})</span>
                  {' '}<ChevronRight size={12} style={{ display: 'inline', verticalAlign: 'middle', color: 'var(--text-muted)' }} />{' '}
                  <span style={{ color: 'var(--accent)' }}>{simResult.dest_ip}{simResult.port ? `:${simResult.port}` : ''}</span>
                  {simResult.port && simResult.protocol ? ` ${simResult.protocol.toUpperCase()}` : ''}
                  {'  ·  '}profil: <strong>{simResult.group_name ?? 'profilsiz'}</strong>
                </div>

                {simResult.matched_rule && (
                  <div style={{ marginBottom: '0.6rem' }}>
                    Eşleşen kural:{' '}
                    <Badge variant={simResult.matched_rule.action === 'ALLOW' ? 'success' : 'danger'}>
                      {simResult.matched_rule.action}
                    </Badge>{' '}
                    <span style={{ fontFamily: 'monospace' }}>
                      {simResult.matched_rule.scope === 'dns' ? 'DNS' : simResult.matched_rule.scope} · {simResult.matched_rule.target_network}
                      {rulePortSpec(simResult.matched_rule) ? `:${rulePortSpec(simResult.matched_rule)}` : ''}
                    </span>
                    {simResult.matched_rule.description && (
                      <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                        {simResult.matched_rule.description}
                      </div>
                    )}
                  </div>
                )}

                {simResult.trace.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ padding: '0.3rem 0.7rem', fontSize: '0.78rem' }}
                    onClick={() => setSimTraceOpen((v) => !v)}
                  >
                    {simTraceOpen ? 'Değerlendirme izini gizle' : `Değerlendirme izini göster (${simResult.trace.length} kural)`}
                  </button>
                )}

                {simTraceOpen && (
                  <div style={{ marginTop: '0.75rem', background: '#090d16', borderRadius: '8px', border: '1px solid var(--border)', padding: '0.75rem 1rem', fontFamily: 'monospace', fontSize: '0.8rem', lineHeight: '1.7' }}>
                    {simResult.trace.map((t, i) => (
                      <div key={i} style={{ display: 'flex', gap: '0.5rem', color: t.matched ? (t.action === 'ALLOW' ? '#10b981' : '#ef4444') : 'var(--text-muted)' }}>
                        <span style={{ width: '1.2rem', flexShrink: 0 }}>{t.matched ? '▶' : ' '}</span>
                        <span style={{ wordBreak: 'break-all' }}>
                          [{t.scope === 'dns' ? 'dns' : t.scope}] {t.action} {t.target_network}
                          {rulePortSpec(t) ? `:${rulePortSpec(t)}` : ''}{t.protocol ? `/${t.protocol}` : ''}
                          {t.matched ? '  → eşleşti' : ''}
                        </span>
                      </div>
                    ))}
                    <div style={{ color: 'var(--text-muted)', marginTop: '0.35rem' }}>
                      (eşleşme yoksa: varsayılan strict reject)
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* ── Global Rules Card ────────────────────────────────────────── */}
        <div className="glass-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', borderBottom: '1px solid var(--border)', paddingBottom: '1.25rem', marginBottom: '1.25rem' }}>
            <div>
              <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.35rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
                <Globe size={20} className="text-accent" />
                Genel Kurallar
              </h2>
              <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
                Tüm profiller için geçerli kurallar. Profil kurallarından önce değerlendirilir.
              </p>
              <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '0.5rem', fontFamily: 'monospace' }}>
                chain: chain_global
              </div>
            </div>
            {isMaster && (
              <button
                className="btn btn-secondary"
                style={{ padding: '0.5rem 1rem', fontSize: '0.85rem' }}
                onClick={() => openAddRuleModal(null, 'Genel Kural Ekle')}
              >
                <Plus size={14} /> Genel Kural Ekle
              </button>
            )}
          </div>

          <h3 style={{ fontSize: '0.9rem', fontWeight: 600, color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.5px', marginBottom: '0.75rem' }}>
            Genel Erişim Kuralları
          </h3>
          <RuleTable
            rules={globalRules}
            emptyText="Genel kural tanımlanmamış. Profil bazlı kurallar ilgili üyelere uygulanır."
            isMaster={isMaster}
            onToggle={handleToggleRule}
            onEdit={openEditRuleModal}
            onDelete={handleDeleteRule}
          />
        </div>

        {/* ── Per-Group Cards ──────────────────────────────────────────── */}
        {groups.length > 0 ? (
          groups.map((group) => (
            <div className="glass-card" key={group.id}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', borderBottom: '1px solid var(--border)', paddingBottom: '1.25rem', marginBottom: '1.25rem' }}>
                <div>
                  <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.35rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
                    <Shield size={20} className="text-accent" />
                    {group.name}
                  </h2>
                  <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}>{group.description || 'Açıklama girilmedi.'}</p>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '0.5rem', fontFamily: 'monospace' }}>
                    set: @{nftSetName(group)} · chain: {nftChainName(group)}
                  </div>
                </div>
                {isMaster && (
                  <div style={{ display: 'flex', gap: '0.75rem' }}>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: '0.5rem 1rem', fontSize: '0.85rem' }}
                      onClick={() => openAddRuleModal(group.id, `${group.name} — Kural Ekle`)}
                    >
                      <Plus size={14} /> Kural Ekle
                    </button>
                    <button
                      className="btn btn-secondary"
                      style={{ padding: '0.5rem 0.75rem' }}
                      title="Grubu düzenle"
                      onClick={() => openEditGroupModal(group)}
                    >
                      <Pencil size={15} />
                    </button>
                    <button
                      className="btn btn-danger"
                      style={{ padding: '0.5rem 0.75rem' }}
                      onClick={() => handleDeleteGroup(group.id)}
                    >
                      <Trash2 size={16} />
                    </button>
                  </div>
                )}
              </div>

              <h3 style={{ fontSize: '0.9rem', fontWeight: 600, color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.5px', marginBottom: '0.75rem' }}>
                Erişim İzinleri (ACL Listesi)
              </h3>
              <RuleTable
                rules={group.acl_rules ?? []}
                emptyText="Tanımlanmış kural bulunmuyor. Bu profile atanan üyeler sadece Genel Kurallar'a tabidir."
                isMaster={isMaster}
                onToggle={handleToggleRule}
                onEdit={openEditRuleModal}
                onDelete={handleDeleteRule}
              />
            </div>
          ))
        ) : (
          <div className="glass-card" style={{ textAlign: 'center', padding: '3rem', color: 'var(--text-muted)' }}>
            Sistemde henüz erişim profili tanımlanmamıştır. Sağ üstten yeni profil oluşturabilirsiniz.
          </div>
        )}

        {/* ── Firewall Ruleset + Audit ──────────────────────────────────── */}
        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
            <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.35rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Terminal size={20} className="text-accent" />
              Güvenlik Duvarı nftables Görünümü
            </h2>
            <button className="btn btn-secondary" style={{ padding: '0.4rem 0.75rem' }} onClick={handleRefreshFirewall}>
              <RefreshCw size={14} />
            </button>
          </div>

          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '1.25rem', lineHeight: '1.4' }}>
            Üst bölüm host üzerindeki aktif <code>inet ovpn_filter</code> tablosunu, alt bölüm son ACL profil/kural değişikliklerini gösterir.
          </p>

          <div style={{
            background: '#090d16',
            borderRadius: '12px',
            border: '1px solid var(--border)',
            padding: '1.25rem',
            fontFamily: 'monospace',
            fontSize: '0.85rem',
            lineHeight: '1.6',
            color: '#10b981',
            minHeight: '240px',
            maxHeight: '380px',
            overflowY: 'auto',
            boxShadow: 'inset 0 4px 20px rgba(0,0,0,0.8)',
          }}>
            <div style={{ display: 'flex', gap: '0.5rem', color: 'var(--text-muted)', borderBottom: '1px solid rgba(255,255,255,0.05)', paddingBottom: '0.5rem', marginBottom: '0.75rem' }}>
              <Terminal size={14} />
              <span>bash - root@vpn:~# nft list table inet ovpn_filter</span>
            </div>
            {firewallRuleset.length > 0 ? (
              firewallRuleset.map((line, index) => (
                <div key={index} style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all', color: line.startsWith('[ERR]') ? 'var(--danger)' : '#cbd5e1' }}>
                  {line || ' '}
                </div>
              ))
            ) : (
              <span style={{ color: 'var(--text-muted)' }}>
                Aktif nftables tablosu henüz okunamadı.
              </span>
            )}
          </div>

          <div style={{ marginTop: '1rem', border: '1px solid var(--border)', borderRadius: '12px', overflow: 'hidden' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.85rem 1rem', background: 'rgba(255,255,255,0.03)', borderBottom: '1px solid var(--border)', color: 'var(--text-secondary)', fontSize: '0.85rem', fontWeight: 600 }}>
              <ShieldCheck size={15} className="text-accent" />
              <span>ACL Değişiklik Geçmişi</span>
            </div>
            {aclHistory.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column' }}>
                {aclHistory.map((entry, index) => (
                  <div
                    key={entry.id}
                    style={{
                      display: 'grid',
                      gridTemplateColumns: '150px 150px 1fr',
                      gap: '0.85rem',
                      alignItems: 'center',
                      padding: '0.85rem 1rem',
                      borderBottom: index < aclHistory.length - 1 ? '1px solid var(--border)' : 'none',
                      fontSize: '0.82rem',
                    }}
                  >
                    <div style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                      {formatAclTimestamp(entry.timestamp)}
                    </div>
                    <div>
                      <Badge variant={entry.severity === 'WARNING' ? 'warning' : 'primary'}>
                        {ACL_EVENT_LABELS[entry.event_type] ?? entry.event_type}
                      </Badge>
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <div style={{ color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {aclSummary(entry.details)}
                      </div>
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', marginTop: '0.15rem' }}>
                        {entry.actor || '—'}{entry.device_name ? ` · ${entry.device_name}` : ''}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ padding: '1.25rem', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                Henüz ACL profil/kural değişikliği kaydı bulunmuyor.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* ── Add Group Modal ────────────────────────────────────────────── */}
      {showAddGroupModal && (
        <div className="modal-overlay">
          <div className="glass-card modal-content" style={{ maxWidth: '480px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
              <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.35rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                {editingGroupId ? <Pencil size={20} className="text-accent" /> : <Plus size={20} className="text-accent" />}
                {editingGroupId ? 'Erişim Profilini Düzenle' : 'Erişim Profili Oluştur'}
              </h2>
              <button style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }} onClick={closeGroupModal}>
                <X size={20} />
              </button>
            </div>

            <form onSubmit={handleSaveGroup}>
              <div className="form-group">
                <label className="form-label" htmlFor="group-name">Profil Adı</label>
                <input
                  id="group-name"
                  type="text"
                  className="form-input"
                  placeholder="Örn: Finance, Developers, Marketing"
                  value={groupName}
                  onChange={(e) => setGroupName(e.target.value)}
                  required
                />
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="group-desc">Açıklama</label>
                <input
                  id="group-desc"
                  type="text"
                  className="form-input"
                  placeholder="Bu grubun işlevsel subnet yetkileri açıklaması..."
                  value={groupDesc}
                  onChange={(e) => setGroupDesc(e.target.value)}
                />
              </div>

              <div style={{ display: 'flex', gap: '0.75rem', marginTop: '1.5rem', justifyContent: 'flex-end' }}>
                <button type="button" className="btn btn-secondary" onClick={closeGroupModal}>İptal</button>
                <button type="submit" className="btn btn-accent">{editingGroupId ? 'Değişiklikleri Kaydet' : 'Grubu Kaydet'}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ── Add / Edit ACL Rule Modal ──────────────────────────────────── */}
      {showAddRuleModal && (
        <div className="modal-overlay">
          <div className="glass-card modal-content" style={{ maxWidth: '480px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
              <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.35rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                {editingRuleId ? <Pencil size={20} className="text-accent" /> : <Plus size={20} className="text-accent" />}
                {ruleModalTitle || (editingRuleId ? 'ACL Kuralı Düzenle' : 'Erişim Kuralı Ekle')}
              </h2>
              <button style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }} onClick={() => setShowAddRuleModal(false)}>
                <X size={20} />
              </button>
            </div>

            {selectedGroupId === null && (
              <div style={{ background: 'rgba(99,102,241,0.1)', border: '1px solid rgba(99,102,241,0.3)', borderRadius: '8px', padding: '0.65rem 1rem', marginBottom: '1rem', fontSize: '0.82rem', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Globe size={13} />
                Bu kural tüm profillere uygulanacak (Genel Kural).
              </div>
            )}

            <form onSubmit={handleSaveRule}>
              <div className="form-group">
                <label className="form-label" htmlFor="target-cidr">Hedef IP / IP Bloğu (CIDR Formatı)</label>
                <input
                  id="target-cidr"
                  type="text"
                  className="form-input"
                  placeholder="Örn: 10.20.30.0/24 veya 192.168.1.50/32"
                  value={targetNetwork}
                  onChange={(e) => setTargetNetwork(e.target.value)}
                  required
                />
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="rule-desc">Açıklama (opsiyonel)</label>
                <input
                  id="rule-desc"
                  type="text"
                  className="form-input"
                  placeholder="Örn: ERP sunucusu — muhasebe ekibi"
                  maxLength={255}
                  value={ruleDesc}
                  onChange={(e) => setRuleDesc(e.target.value)}
                />
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="rule-action">Erişim Kararı (Action)</label>
                <select
                  id="rule-action"
                  className="form-select"
                  value={action}
                  onChange={(e) => setAction(e.target.value)}
                >
                  <option value="ALLOW">İZİN VER (ALLOW)</option>
                  <option value="DENY">ENGELLE (DENY)</option>
                </select>
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="rule-priority">Öncelik (düşük = önce işlenir)</label>
                <input
                  id="rule-priority"
                  type="number"
                  className="form-input"
                  value={priority}
                  onChange={(e) => setPriority(Number(e.target.value))}
                  required
                />
              </div>

              <div style={{ display: 'flex', gap: '0.75rem' }}>
                <div className="form-group" style={{ flex: 1 }}>
                  <label className="form-label">Port (opsiyonel)</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="örn: 443 veya 80,443,8000-8010"
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </div>
                <div className="form-group" style={{ flex: 1 }}>
                  <label className="form-label">Protokol</label>
                  <select
                    className="form-select"
                    value={protocol}
                    onChange={(e) => setProtocol(e.target.value)}
                    disabled={!port}
                  >
                    <option value="">TCP + UDP</option>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                </div>
              </div>
              {!port && (
                <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '-0.5rem', marginBottom: '1rem' }}>
                  Port boş bırakılırsa bu IP bloğuna tüm portlar dahil edilir.
                </p>
              )}
              {port && (
                <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '-0.5rem', marginBottom: '1rem' }}>
                  Çoklu port için virgül, aralık için tire kullanın: 80,443,8000-8010.
                </p>
              )}

              <div style={{ display: 'flex', gap: '0.75rem', marginTop: '1.5rem', justifyContent: 'flex-end' }}>
                <button type="button" className="btn btn-secondary" onClick={() => setShowAddRuleModal(false)}>İptal</button>
                <button type="submit" className="btn btn-accent">
                  {editingRuleId ? 'Değişiklikleri Kaydet' : 'Kuralı Uygula'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </Layout>
  );
};

export default Groups;
