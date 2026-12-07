import React, { useState, useEffect, useCallback, useRef } from 'react';
import Layout from '../components/Layout';
import Badge from '../components/Badge';
import Select from '../components/Select';
import client, { apiError } from '../api/client';
import { formatBytes } from '../utils/format';
import {
  UserPlus, Trash2, Mail, PowerOff, Power, ChevronDown, ChevronUp,
  Laptop, Plus, Monitor, RefreshCw, AlertCircle, Download,
  Pencil, Check, X, Search, BarChart2, Wifi, WifiOff, ArrowDown, ArrowUp, Route, CalendarDays, KeyRound, StickyNote,
  Smartphone, Tablet
} from 'lucide-react';

interface Device {
  id: number;
  name: string;
  assigned_ip: string;
  device_username: string;
  is_active: boolean;
  last_seen_at: string | null;
}

interface User {
  id: number;
  email: string;
  full_name: string | null;
  notes: string | null;
  max_devices: number | null;   // null → varsayılan limit
  device_limit: number;        // yürürlükteki limit
  is_active: boolean;
  group_id: number | null;
  portal_can_create_devices: boolean;
  portal_can_delete_devices: boolean;
  custom_routes: string | null;
  group: { name: string } | null;
  groups: { id: number; name: string }[];
  devices: Device[];
  created_at: string;
}

interface Group { id: number; name: string; }

interface AdminPageProps {
  currentView: string;
  onViewChange: (view: string) => void;
}

const PAGE_SIZE = 25;

// Cihaz adı için hazır seçenekler. Alan serbest metin olarak kalıyor — bunlar
// yalnız yazmaya gerek bırakmıyor. Tek bir "Örn: Work Laptop" ipucu varken her
// hesabın ilk cihazı laptop adıyla açılıyordu, oysa sadece telefona hesap
// açılan durumlar da var. Adlar ASCII: device_username bu addan türetiliyor.
const DEVICE_PRESETS = [
  { label: 'Laptop', Icon: Laptop },
  { label: 'Telefon', Icon: Smartphone },
  { label: 'Tablet', Icon: Tablet },
] as const;

const Users: React.FC<AdminPageProps> = ({ currentView, onViewChange }) => {
  const [users, setUsers] = useState<User[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [search, setSearch] = useState('');            // input value (updates per keystroke)
  const [searchQuery, setSearchQuery] = useState('');  // debounced value that drives fetches
  const [groupFilter, setGroupFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [expandedUser, setExpandedUser] = useState<number | null>(null);
  const searchTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Create user modal
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newEmail, setNewEmail] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newGroupIds, setNewGroupIds] = useState<string[]>([]);
  const [newNotes, setNewNotes] = useState('');
  const [newPortalCanCreateDevices, setNewPortalCanCreateDevices] = useState(false);
  const [newPortalCanDeleteDevices, setNewPortalCanDeleteDevices] = useState(false);
  const [createLoading, setCreateLoading] = useState(false);
  const [createError, setCreateError] = useState('');
  // One-time passcode modal — shown on every user creation and by the admin
  // "regenerate & show" action. `note` explains the context.
  const [otpInfo, setOtpInfo] = useState<{ email: string; passcode: string; note?: string } | null>(null);
  const [otpCopied, setOtpCopied] = useState(false);
  // Add-device flow deferred until the passcode modal is closed (so the modals
  // don't stack on top of each other after user creation).
  const [pendingAddDevice, setPendingAddDevice] = useState<{ userId: number; label: string } | null>(null);
  const openOtpModal = (info: { email: string; passcode: string; note?: string }) => {
    setOtpCopied(false);
    setOtpInfo(info);
  };
  const closeOtpModal = () => {
    setOtpInfo(null);
    if (pendingAddDevice) {
      openAddDevice(pendingAddDevice.userId, pendingAddDevice.label);
      setPendingAddDevice(null);
    }
  };

  // Email inline edit
  const [editEmailUserId, setEditEmailUserId] = useState<number | null>(null);
  const [editEmailValue, setEditEmailValue] = useState('');
  const [editEmailLoading, setEditEmailLoading] = useState(false);
  const [editEmailError, setEditEmailError] = useState('');

  // Full name inline edit
  const [editNameUserId, setEditNameUserId] = useState<number | null>(null);
  const [editNameValue, setEditNameValue] = useState('');
  const [editNameLoading, setEditNameLoading] = useState(false);

  // Notes inline edit
  const [editLimitUserId, setEditLimitUserId] = useState<number | null>(null);
  const [editLimitValue, setEditLimitValue] = useState<string>('');
  const [editLimitLoading, setEditLimitLoading] = useState(false);
  const [editNotesUserId, setEditNotesUserId] = useState<number | null>(null);
  const [editNotesValue, setEditNotesValue] = useState('');
  const [editNotesLoading, setEditNotesLoading] = useState(false);

  // Custom routes inline edit
  const [editRoutesUserId, setEditRoutesUserId] = useState<number | null>(null);
  const [editRoutesValue, setEditRoutesValue] = useState('');
  const [editRoutesLoading, setEditRoutesLoading] = useState(false);
  const [editRoutesError, setEditRoutesError] = useState('');

  // Group inline edit
  const [editGroupUserId, setEditGroupUserId] = useState<number | null>(null);
  const [editGroupValue, setEditGroupValue] = useState<string[]>([]);
  const [editGroupLoading, setEditGroupLoading] = useState(false);

  // Add device modal
  const [addDeviceUserId, setAddDeviceUserId] = useState<number | null>(null);
  const [addDeviceUserLabel, setAddDeviceUserLabel] = useState('');
  const [newDeviceName, setNewDeviceName] = useState('');
  const [addDeviceLoading, setAddDeviceLoading] = useState(false);
  const [addDeviceError, setAddDeviceError] = useState('');

  // Device name inline edit
  const [editDeviceName, setEditDeviceName] = useState<{ userId: number; deviceId: number } | null>(null);
  const [editDeviceNameValue, setEditDeviceNameValue] = useState('');
  const [editDeviceNameLoading, setEditDeviceNameLoading] = useState(false);

  // .ovpn config modal (add + view)
  const [ovpnModal, setOvpnModal] = useState<{ content: string; filename: string; deviceName: string; deviceUsername: string; deviceId: number; userId: number } | null>(null);
  const [installTab, setInstallTab] = useState<'windows' | 'macos' | 'linux' | 'ios' | 'android'>('windows');

  // User stats modal
  interface StatsLog { id: number; timestamp: string; event_type: string; device_name: string | null; details: string | null; }
  interface DeviceTraffic { device_id: number; device_name: string; assigned_ip: string; is_active: boolean; total_rx: number; total_tx: number; last_seen_at: string | null; }
  interface DailyUsage { date: string; connection_count: number; device_id: number; device_name: string; device_username: string; rx_bytes: number; tx_bytes: number; total_bytes: number; last_seen_at: string | null; }
  interface UserStats { user_id: number; email: string; full_name: string | null; connection_logs: StatsLog[]; devices_traffic: DeviceTraffic[]; daily_usage: DailyUsage[]; }
  const [statsModal, setStatsModal] = useState<UserStats | null>(null);
  const [statsTab, setStatsTab] = useState<'traffic' | 'days' | 'history'>('traffic');
  const [statsLoading, setStatsLoading] = useState(false);

  const fetchUsers = useCallback(async (p = page, q = searchQuery, gid = groupFilter) => {
    setLoading(true);
    try {
      const params: Record<string, string | number> = { limit: PAGE_SIZE, offset: p * PAGE_SIZE };
      if (q.trim()) params.search = q.trim();
      if (gid) params.group_id = parseInt(gid);
      const res = await client.get('/api/users', { params });
      const newTotal: number = res.data.total;
      // Deleting the last user on the last page left `page` past the end: an
      // empty table and, with one page left, no pager to navigate back.
      const lastPage = Math.max(0, Math.ceil(newTotal / PAGE_SIZE) - 1);
      if (p > lastPage) {
        setTotal(newTotal);
        setPage(lastPage);  // re-runs fetchUsers via its deps
        return;
      }
      setUsers(res.data.items);
      setTotal(newTotal);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, [page, searchQuery, groupFilter]);

  useEffect(() => {
    client.get('/api/groups').then(r => setGroups(r.data)).catch(() => {});
  }, []);

  useEffect(() => { fetchUsers(); }, [fetchUsers]);

  const openStatsModal = async (userId: number) => {
    setStatsLoading(true);
    setStatsTab('traffic');
    setStatsModal(null);
    try {
      const res = await client.get(`/api/users/${userId}/stats`);
      setStatsModal(res.data);
    } catch (e) { alert(apiError(e, 'İstatistikler alınamadı')); }
    finally { setStatsLoading(false); }
  };

  const handleSearchChange = (val: string) => {
    // Only the debounced searchQuery feeds fetchUsers' deps — typing updates
    // the input instantly but a fetch fires once, 350ms after the last key.
    setSearch(val);
    if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
    searchTimerRef.current = setTimeout(() => {
      setPage(0);
      setSearchQuery(val);
    }, 350);
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError('');
    setCreateLoading(true);
    try {
      const res = await client.post('/api/users', {
        email: newEmail,
        full_name: newFullName.trim() || null,
        notes: newNotes.trim() || null,
        group_ids: newGroupIds.map(Number),
        portal_can_create_devices: newPortalCanCreateDevices,
        portal_can_delete_devices: newPortalCanDeleteDevices,
      });
      const createdUser = res.data;
      setShowCreateModal(false);
      setNewEmail(''); setNewFullName(''); setNewGroupIds([]); setNewNotes('');
      setNewPortalCanCreateDevices(false); setNewPortalCanDeleteDevices(false);
      await fetchUsers();
      setExpandedUser(createdUser.id);
      const deviceLabel = createdUser.full_name || createdUser.email;
      // Passcode oluşturmada tek sefer döner — her zaman admin'e göster.
      // Cihaz ekleme ekranı, kod penceresi kapatılınca açılır (üst üste binmesin).
      if (createdUser.one_time_passcode) {
        setPendingAddDevice({ userId: createdUser.id, label: deviceLabel });
        openOtpModal({
          email: createdUser.email,
          passcode: createdUser.one_time_passcode,
          note: createdUser.credentials_emailed
            ? 'Kullanıcı oluşturuldu; geçiş kodu e-posta ile de gönderildi.'
            : 'Kullanıcı oluşturuldu. E-posta gönderilemedi (SMTP kapalı veya hatalı).',
        });
      } else {
        openAddDevice(createdUser.id, deviceLabel);
      }
    } catch (err: unknown) {
      setCreateError(apiError(err, 'Kullanıcı oluşturulamadı'));
    } finally {
      setCreateLoading(false);
    }
  };

  const openCreateUserModal = () => {
    setNewEmail('');
    setNewFullName('');
    setNewGroupIds([]);
    setNewPortalCanCreateDevices(false);
    setNewPortalCanDeleteDevices(false);
    setCreateError('');
    setShowCreateModal(true);
  };

  const openAddDevice = (userId: number, label: string) => {
    setAddDeviceUserId(userId);
    setAddDeviceUserLabel(label);
    setAddDeviceError('');
    setNewDeviceName('');
  };

  const closeAddDevice = () => {
    setAddDeviceUserId(null);
    setAddDeviceUserLabel('');
    setNewDeviceName('');
  };

  const handleEmailEdit = (user: User) => {
    setEditEmailUserId(user.id);
    setEditEmailValue(user.email);
    setEditEmailError('');
    setEditNameUserId(null);
    setEditGroupUserId(null);
    setEditNotesUserId(null);
  };

  const handleEmailSave = async (userId: number) => {
    setEditEmailError('');
    setEditEmailLoading(true);
    try {
      await client.put(`/api/users/${userId}`, { email: editEmailValue });
      setEditEmailUserId(null);
      fetchUsers();
    } catch (err: unknown) {
      setEditEmailError(apiError(err, 'E-posta güncellenemedi'));
    } finally {
      setEditEmailLoading(false);
    }
  };

  const handleNameEdit = (user: User) => {
    setEditNameUserId(user.id);
    setEditNameValue(user.full_name || '');
    setEditEmailUserId(null);
    setEditGroupUserId(null);
    setEditNotesUserId(null);
  };

  const handleNameSave = async (userId: number) => {
    setEditNameLoading(true);
    try {
      await client.put(`/api/users/${userId}`, { full_name: editNameValue.trim() || '' });
      setEditNameUserId(null);
      fetchUsers();
    } catch (e) { alert(apiError(e, 'Ad güncellenemedi')); }
    finally { setEditNameLoading(false); }
  };

  const handleLimitSave = async (userId: number) => {
    setEditLimitLoading(true);
    try {
      // Boş gönderim limiti varsayılana döndürür (backend fields_set ile ayırt eder).
      const raw = editLimitValue.trim();
      await client.put(`/api/users/${userId}`, { max_devices: raw ? Number(raw) : null });
      setEditLimitUserId(null);
      fetchUsers();
    } catch (e) { alert(apiError(e, 'Cihaz limiti güncellenemedi')); }
    finally { setEditLimitLoading(false); }
  };

  const handleNotesEdit = (user: User) => {
    setEditNotesUserId(user.id);
    setEditNotesValue(user.notes || '');
    setEditNameUserId(null);
    setEditEmailUserId(null);
    setEditGroupUserId(null);
  };

  const handleNotesSave = async (userId: number) => {
    setEditNotesLoading(true);
    try {
      // Boş gönderim notu siler (backend fields_set ile ayırt eder).
      await client.put(`/api/users/${userId}`, { notes: editNotesValue.trim() });
      setEditNotesUserId(null);
      fetchUsers();
    } catch (e) { alert(apiError(e, 'Not güncellenemedi')); }
    finally { setEditNotesLoading(false); }
  };

  const handleGroupEdit = (user: User) => {
    setEditGroupUserId(user.id);
    const ids = user.groups?.length ? user.groups.map(g => String(g.id)) : (user.group_id ? [String(user.group_id)] : []);
    setEditGroupValue(ids);
    setEditEmailUserId(null);
    setEditNameUserId(null);
    setEditNotesUserId(null);
  };

  const handleGroupSave = async (userId: number) => {
    setEditGroupLoading(true);
    try {
      await client.put(`/api/users/${userId}`, {
        group_ids: editGroupValue.map(Number),
      });
      setEditGroupUserId(null);
      fetchUsers();
    } catch (e) { alert(apiError(e, 'Erişim profili güncellenemedi')); }
    finally { setEditGroupLoading(false); }
  };

  const handleRoutesSave = async (userId: number) => {
    setEditRoutesLoading(true);
    setEditRoutesError('');
    try {
      await client.put(`/api/users/${userId}`, { custom_routes: editRoutesValue });
      setEditRoutesUserId(null);
      fetchUsers();
    } catch (err: unknown) {
      setEditRoutesError(apiError(err, 'Kaydedilemedi'));
    } finally { setEditRoutesLoading(false); }
  };

  const toggleStringId = (values: string[], id: string) =>
    values.includes(id) ? values.filter(v => v !== id) : [...values, id];

  const handleToggleActive = async (user: User) => {
    try {
      await client.put(`/api/users/${user.id}`, { is_active: !user.is_active });
      fetchUsers();
    } catch (e) { alert(apiError(e, 'Kullanıcı durumu değiştirilemedi — değişiklik uygulanmadı')); }
  };

  const handlePortalPermissionChange = async (
    user: User,
    field: 'portal_can_create_devices' | 'portal_can_delete_devices',
    value: boolean,
  ) => {
    try {
      await client.put(`/api/users/${user.id}`, { [field]: value });
      fetchUsers();
    } catch (err: unknown) {
      alert(apiError(err, 'Portal izni güncellenemedi'));
    }
  };

  const handleDeleteUser = async (user: User) => {
    if (!confirm(`"${user.full_name || user.email}" kullanıcısını ve tüm cihazlarını silmek istediğinize emin misiniz?`)) return;
    try {
      await client.delete(`/api/users/${user.id}`);
      fetchUsers();
    } catch (e) { alert(apiError(e, 'Kullanıcı silinemedi — değişiklik uygulanmadı')); }
  };

  const handleRegeneratePasscode = async (user: User) => {
    // Passcodes are stored hash-only — "viewing" the code means regenerating it.
    if (!confirm(`"${user.full_name || user.email}" için yeni geçiş kodu üretilsin mi?\n\nMevcut kod ve açık portal oturumları geçersiz olacak; yeni kod bir kez gösterilecek.`)) return;
    try {
      const res = await client.post(`/api/users/${user.id}/regenerate-passcode`);
      openOtpModal({
        email: res.data.email,
        passcode: res.data.passcode,
        note: 'Yeni geçiş kodu üretildi (eski kod geçersiz).',
      });
    } catch (err: unknown) {
      alert(apiError(err, 'Geçiş kodu üretilemedi.'));
    }
  };

  const handleSendEmail = async (userId: number) => {
    try {
      await client.post(`/api/users/${userId}/send-email`);
      alert('Yeni passcode oluşturuldu ve e-posta gönderildi.');
    } catch (err: unknown) {
      alert(apiError(err, 'E-posta gönderilemedi.'));
    }
  };

  const handleAddDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!addDeviceUserId) return;
    setAddDeviceError('');
    setAddDeviceLoading(true);
    try {
      const res = await client.post(`/api/users/${addDeviceUserId}/devices`, { name: newDeviceName });
      const device = res.data;

      try {
        const cfgRes = await client.get(`/api/users/${addDeviceUserId}/devices/${device.id}/config`);
        setInstallTab('windows');
        setOvpnModal({ content: cfgRes.data.content, filename: cfgRes.data.filename, deviceName: newDeviceName, deviceUsername: device.device_username, deviceId: device.id, userId: addDeviceUserId! });
      } catch { /* devam et, config sonra alınabilir */ }

      closeAddDevice();
      fetchUsers();
    } catch (err: unknown) {
      setAddDeviceError(apiError(err, 'Cihaz eklenemedi'));
    } finally {
      setAddDeviceLoading(false);
    }
  };

  const handleViewDeviceConfig = async (userId: number, device: Device) => {
    try {
      const res = await client.get(`/api/users/${userId}/devices/${device.id}/config`);
      setInstallTab('windows');
      setOvpnModal({ content: res.data.content, filename: res.data.filename, deviceName: device.name, deviceUsername: device.device_username, deviceId: device.id, userId });
    } catch (err: unknown) {
      alert('Config alınamadı: ' + apiError(err, 'Hata'));
    }
  };

  const downloadAdminPackage = async (userId: number, deviceId: number, deviceUsername: string) => {
    try {
      const res = await client.get(`/api/users/${userId}/devices/${deviceId}/package`, { responseType: 'blob' });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${deviceUsername}_vpn_kurulum.zip`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err: unknown) {
      alert('Paket indirilemedi: ' + apiError(err, 'Hata'));
    }
  };

  const downloadOvpn = (content: string, filename: string) => {
    const blob = new Blob([content], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
  };

  const handleDeleteDevice = async (userId: number, deviceId: number, deviceName: string) => {
    if (!confirm(`"${deviceName}" cihazını silmek istediğinize emin misiniz?`)) return;
    try {
      await client.delete(`/api/users/${userId}/devices/${deviceId}`);
      fetchUsers();
    } catch (e) { alert(apiError(e, 'Cihaz silinemedi — değişiklik uygulanmadı')); }
  };

  const handleToggleDevice = async (userId: number, deviceId: number) => {
    try {
      await client.patch(`/api/users/${userId}/devices/${deviceId}/toggle`);
      fetchUsers();
    } catch (e) { alert(apiError(e, 'Cihaz durumu değiştirilemedi — değişiklik uygulanmadı')); }
  };

  const handleDeviceNameSave = async () => {
    if (!editDeviceName) return;
    setEditDeviceNameLoading(true);
    try {
      await client.patch(`/api/users/${editDeviceName.userId}/devices/${editDeviceName.deviceId}/rename`, { name: editDeviceNameValue });
      setEditDeviceName(null);
      fetchUsers();
    } catch (err: unknown) {
      alert(apiError(err, 'Cihaz adı güncellenemedi'));
    } finally {
      setEditDeviceNameLoading(false);
    }
  };

  const totalPages = Math.ceil(total / PAGE_SIZE);

  return (
    <Layout currentView={currentView} onViewChange={onViewChange} role="admin">
      <div style={{ padding: '2rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div>
            <h2 style={{ fontSize: '1.4rem', fontWeight: 700, marginBottom: '0.25rem' }}>Kullanıcı Yönetimi</h2>
            <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              {total} kullanıcı
            </p>
          </div>
          <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <div style={{ position: 'relative' }}>
              <Search size={15} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
              <input
                className="form-input"
                style={{ paddingLeft: '2rem', height: '38px', fontSize: '0.85rem', width: '200px' }}
                placeholder="İsim veya e-posta ara..."
                value={search}
                onChange={e => handleSearchChange(e.target.value)}
              />
            </div>
            <div style={{ width: '160px' }}>
              <Select
                value={groupFilter}
                onChange={v => { setGroupFilter(v); setPage(0); }}
                placeholder="Profiller"
                options={groups.map(g => ({ value: String(g.id), label: g.name }))}
              />
            </div>
            <button className="btn btn-primary" onClick={openCreateUserModal}>
              <UserPlus size={16} style={{ marginRight: '0.5rem' }} />
              Yeni Kullanıcı
            </button>
          </div>
        </div>

        {/* User cards */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          {loading ? (
            <div style={{ display: 'flex', justifyContent: 'center', padding: '3rem' }}>
              <RefreshCw className="animate-spin" size={24} style={{ color: 'var(--accent)' }} />
            </div>
          ) : users.length === 0 ? (
            <div className="glass-card" style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '3rem' }}>
              {search || groupFilter ? 'Arama kriterlerine uygun kullanıcı bulunamadı.' : 'Henüz kullanıcı eklenmedi.'}
            </div>
          ) : users.map(user => (
            <React.Fragment key={user.id}>
              <div className="glass-card" style={{ padding: '1.25rem 1.5rem' }}>

                {/* Ana satır */}
                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>

                  {/* İsim + E-posta */}
                  <div style={{ flex: '1 1 260px', minWidth: 0 }}>
                    {editNameUserId === user.id ? (
                      <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center', marginBottom: '0.2rem' }}>
                        <input
                          type="text"
                          className="form-input"
                          style={{ padding: '0.3rem 0.6rem', fontSize: '0.88rem', maxWidth: '200px' }}
                          value={editNameValue}
                          onChange={e => setEditNameValue(e.target.value)}
                          placeholder="Ad Soyad"
                          autoFocus
                          onKeyDown={e => { if (e.key === 'Enter') handleNameSave(user.id); if (e.key === 'Escape') setEditNameUserId(null); }}
                        />
                        <button className="btn btn-primary" style={{ padding: '0.3rem 0.5rem' }} onClick={() => handleNameSave(user.id)} disabled={editNameLoading}>
                          {editNameLoading ? <RefreshCw size={12} className="animate-spin" /> : <Check size={12} />}
                        </button>
                        <button className="btn btn-secondary" style={{ padding: '0.3rem 0.5rem' }} onClick={() => setEditNameUserId(null)}>
                          <X size={12} />
                        </button>
                      </div>
                    ) : (
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', marginBottom: user.full_name ? '0.1rem' : 0 }}>
                        {user.full_name ? (
                          <span
                            style={{ fontWeight: 700, fontSize: '0.97rem', cursor: 'pointer' }}
                            onClick={() => setExpandedUser(expandedUser === user.id ? null : user.id)}
                          >
                            {user.full_name}
                          </span>
                        ) : (
                          <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem', fontStyle: 'italic' }}>Ad Soyad eklenmedi</span>
                        )}
                        <button
                          onClick={() => handleNameEdit(user)}
                          style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: '0.1rem', flexShrink: 0 }}
                          title="Ad Soyad düzenle"
                        >
                          <Pencil size={12} />
                        </button>
                      </div>
                    )}

                    {/* E-posta satırı */}
                    {editEmailUserId === user.id ? (
                      <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                        <input
                          type="email"
                          className="form-input"
                          style={{ padding: '0.35rem 0.65rem', fontSize: '0.85rem' }}
                          value={editEmailValue}
                          onChange={e => setEditEmailValue(e.target.value)}
                          autoFocus
                          onKeyDown={e => { if (e.key === 'Enter') handleEmailSave(user.id); if (e.key === 'Escape') setEditEmailUserId(null); }}
                        />
                        <button className="btn btn-primary" style={{ padding: '0.35rem 0.55rem' }} onClick={() => handleEmailSave(user.id)} disabled={editEmailLoading}>
                          {editEmailLoading ? <RefreshCw size={12} className="animate-spin" /> : <Check size={12} />}
                        </button>
                        <button className="btn btn-secondary" style={{ padding: '0.35rem 0.55rem' }} onClick={() => setEditEmailUserId(null)}>
                          <X size={12} />
                        </button>
                        {editEmailError && <span style={{ fontSize: '0.75rem', color: 'var(--danger)' }}>{editEmailError}</span>}
                      </div>
                    ) : (
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                        <span
                          style={{ fontSize: user.full_name ? '0.82rem' : '0.95rem', fontWeight: user.full_name ? 400 : 700, color: user.full_name ? 'var(--text-muted)' : 'inherit', wordBreak: 'break-all', cursor: 'pointer' }}
                          onClick={() => setExpandedUser(expandedUser === user.id ? null : user.id)}
                        >
                          {user.email}
                        </span>
                        <button
                          onClick={() => handleEmailEdit(user)}
                          style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: '0.1rem', flexShrink: 0 }}
                          title="E-postayı düzenle"
                        >
                          <Pencil size={12} />
                        </button>
                      </div>
                    )}

                    {/* Not / açıklama satırı */}
                    {editNotesUserId === user.id ? (
                      <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'flex-start', marginTop: '0.35rem' }}>
                        <textarea
                          className="form-input"
                          style={{ padding: '0.35rem 0.6rem', fontSize: '0.82rem', minHeight: '52px', resize: 'vertical', flex: 1 }}
                          value={editNotesValue}
                          onChange={e => setEditNotesValue(e.target.value)}
                          placeholder="Not / açıklama (ör. departman, lokasyon, cihaz bilgisi...)"
                          maxLength={500}
                          autoFocus
                          onKeyDown={e => { if (e.key === 'Escape') setEditNotesUserId(null); }}
                        />
                        <button className="btn btn-primary" style={{ padding: '0.3rem 0.5rem' }} onClick={() => handleNotesSave(user.id)} disabled={editNotesLoading} title="Kaydet">
                          {editNotesLoading ? <RefreshCw size={12} className="animate-spin" /> : <Check size={12} />}
                        </button>
                        <button className="btn btn-secondary" style={{ padding: '0.3rem 0.5rem' }} onClick={() => setEditNotesUserId(null)} title="Vazgeç">
                          <X size={12} />
                        </button>
                      </div>
                    ) : user.notes ? (
                      <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.35rem', marginTop: '0.3rem' }}>
                        <StickyNote size={12} style={{ color: 'var(--text-muted)', flexShrink: 0, marginTop: '0.15rem' }} />
                        <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{user.notes}</span>
                        <button
                          onClick={() => handleNotesEdit(user)}
                          style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: '0.1rem', flexShrink: 0 }}
                          title="Notu düzenle"
                        >
                          <Pencil size={12} />
                        </button>
                      </div>
                    ) : (
                      <button
                        onClick={() => handleNotesEdit(user)}
                        style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: 0, marginTop: '0.3rem', display: 'inline-flex', alignItems: 'center', gap: '0.3rem', fontSize: '0.74rem', fontStyle: 'italic' }}
                        title="Not ekle"
                      >
                        <StickyNote size={11} /> Not ekle
                      </button>
                    )}
                  </div>

                  {/* Erişim profilleri — inline edit */}
                  <div style={{ flexShrink: 0 }}>
                    {editGroupUserId === user.id ? (
                      <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center', flexWrap: 'wrap', maxWidth: '360px' }}>
                        <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                          {groups.map(g => (
                            <label key={g.id} style={{ display: 'flex', alignItems: 'center', gap: '0.25rem', fontSize: '0.78rem', color: 'var(--text-secondary)', background: 'rgba(255,255,255,0.04)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.28rem 0.45rem' }}>
                              <input
                                type="checkbox"
                                checked={editGroupValue.includes(String(g.id))}
                                onChange={() => setEditGroupValue(v => toggleStringId(v, String(g.id)))}
                              />
                              {g.name}
                            </label>
                          ))}
                        </div>
                        <button className="btn btn-primary" style={{ padding: '0.35rem 0.55rem' }} onClick={() => handleGroupSave(user.id)} disabled={editGroupLoading}>
                          {editGroupLoading ? <RefreshCw size={12} className="animate-spin" /> : <Check size={12} />}
                        </button>
                        <button className="btn btn-secondary" style={{ padding: '0.35rem 0.55rem' }} onClick={() => setEditGroupUserId(null)}>
                          <X size={12} />
                        </button>
                      </div>
                    ) : (
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                        {(user.groups?.length ? user.groups : (user.group ? [{ id: user.group_id || 0, name: user.group.name }] : [])).length ? (
                          <div style={{ display: 'flex', gap: '0.25rem', flexWrap: 'wrap', maxWidth: '260px' }}>
                            {(user.groups?.length ? user.groups : (user.group ? [{ id: user.group_id || 0, name: user.group.name }] : [])).map(g => (
                              <Badge key={g.id || g.name} variant="primary">{g.name}</Badge>
                            ))}
                          </div>
                        ) : (
                          <Badge variant="warning">Profil Yok</Badge>
                        )}
                        <button
                          onClick={() => handleGroupEdit(user)}
                          style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: '0.1rem', flexShrink: 0 }}
                          title="Erişim profillerini değiştir"
                        >
                          <Pencil size={12} />
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Durum */}
                  <div style={{ flexShrink: 0 }}>
                    <Badge variant={user.is_active ? 'success' : 'danger'}>
                      {user.is_active ? 'Aktif' : 'Donduruldu'}
                    </Badge>
                  </div>

                  {/* Cihaz sayısı + toggle */}
                  <div style={{ flexShrink: 0 }}>
                    <button
                      onClick={() => setExpandedUser(expandedUser === user.id ? null : user.id)}
                      style={{ background: 'hsla(220,20%,100%,0.06)', border: '1px solid var(--border)', borderRadius: '8px', cursor: 'pointer', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.82rem', padding: '0.35rem 0.75rem' }}
                    >
                      <Monitor size={13} />
                      {user.devices.length} cihaz
                      {expandedUser === user.id ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                    </button>
                  </div>

                  {/* Eylemler */}
                  <div style={{ display: 'flex', gap: '0.4rem', marginLeft: 'auto', flexShrink: 0 }}>
                    <button className="btn btn-secondary" style={{ padding: '0.35rem 0.6rem' }} title="Passcode Sıfırla / Davetiye Gönder" onClick={() => handleSendEmail(user.id)}>
                      <Mail size={14} />
                    </button>
                    <button className="btn btn-secondary" style={{ padding: '0.35rem 0.6rem' }} title="Yeni geçiş kodu üret ve göster (kopyalanabilir)" onClick={() => handleRegeneratePasscode(user)}>
                      <KeyRound size={14} />
                    </button>
                    <button
                      className={`btn ${user.is_active ? 'btn-warning' : 'btn-secondary'}`}
                      style={{ padding: '0.35rem 0.6rem' }}
                      title={user.is_active ? 'Dondur' : 'Aktifleştir'}
                      onClick={() => handleToggleActive(user)}
                    >
                      {user.is_active ? <PowerOff size={14} /> : <Power size={14} />}
                    </button>
                    <button className="btn btn-secondary" style={{ padding: '0.35rem 0.6rem' }} title="Kullanıcı İstatistikleri" onClick={() => openStatsModal(user.id)}>
                      <BarChart2 size={14} />
                    </button>
                    <button className="btn btn-danger" style={{ padding: '0.35rem 0.6rem' }} title="Kullanıcıyı sil" onClick={() => handleDeleteUser(user)}>
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>

                {/* Cihaz listesi (açılır) */}
                {expandedUser === user.id && (
                  <div style={{ marginTop: '1rem', paddingTop: '1rem', borderTop: '1px solid var(--border)' }}>
                    <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.65rem' }}>
                      <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.8rem', color: 'var(--text-secondary)', background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.45rem 0.7rem' }}>
                        <input
                          type="checkbox"
                          checked={user.portal_can_create_devices}
                          onChange={e => handlePortalPermissionChange(user, 'portal_can_create_devices', e.target.checked)}
                        />
                        Portalda cihaz ekleyebilir
                      </label>
                      <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.8rem', color: 'var(--text-secondary)', background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.45rem 0.7rem' }}>
                        <input
                          type="checkbox"
                          checked={user.portal_can_delete_devices}
                          onChange={e => handlePortalPermissionChange(user, 'portal_can_delete_devices', e.target.checked)}
                        />
                        Portalda cihaz silebilir
                      </label>

                      {/* Cihaz limiti — hesap bazında; boş bırakılırsa genel varsayılan */}
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.8rem', color: 'var(--text-secondary)', background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.45rem 0.7rem' }}>
                        <Laptop size={13} style={{ color: 'var(--text-muted)' }} />
                        {editLimitUserId === user.id ? (
                          <>
                            <span>Cihaz limiti</span>
                            <input
                              type="number"
                              className="form-input"
                              style={{ padding: '0.2rem 0.4rem', fontSize: '0.8rem', width: '72px' }}
                              min={1}
                              max={250}
                              placeholder="varsayılan"
                              value={editLimitValue}
                              onChange={e => setEditLimitValue(e.target.value)}
                              autoFocus
                              onKeyDown={e => { if (e.key === 'Escape') setEditLimitUserId(null); }}
                            />
                            <button className="btn btn-primary" style={{ padding: '0.25rem 0.45rem' }} onClick={() => handleLimitSave(user.id)} disabled={editLimitLoading} title="Kaydet">
                              {editLimitLoading ? <RefreshCw size={12} className="animate-spin" /> : <Check size={12} />}
                            </button>
                            <button className="btn btn-secondary" style={{ padding: '0.25rem 0.45rem' }} onClick={() => setEditLimitUserId(null)} title="Vazgeç">
                              <X size={12} />
                            </button>
                          </>
                        ) : (
                          <>
                            <span>
                              Cihaz: <strong style={{ color: 'var(--text-primary)' }}>{user.devices.length}/{user.device_limit}</strong>
                              {user.max_devices == null && <span style={{ color: 'var(--text-muted)' }}> (varsayılan)</span>}
                            </span>
                            <button
                              onClick={() => { setEditLimitUserId(user.id); setEditLimitValue(user.max_devices ? String(user.max_devices) : ''); }}
                              style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: '0.1rem' }}
                              title="Cihaz limitini değiştir (boş = varsayılan)"
                            >
                              <Pencil size={12} />
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {/* Özel Route'lar */}
                    <div style={{ marginBottom: '0.85rem' }}>
                      {editRoutesUserId === user.id ? (
                        <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center', flexWrap: 'wrap' }}>
                          <input
                            type="text"
                            className="form-input"
                            style={{ padding: '0.3rem 0.6rem', fontSize: '0.82rem', flex: 1, minWidth: '200px' }}
                            placeholder="Örn: 10.50.0.0/24, 192.168.5.1/32"
                            value={editRoutesValue}
                            onChange={e => setEditRoutesValue(e.target.value)}
                            autoFocus
                            onKeyDown={e => { if (e.key === 'Enter') handleRoutesSave(user.id); if (e.key === 'Escape') setEditRoutesUserId(null); }}
                          />
                          <button className="btn btn-primary" style={{ padding: '0.3rem 0.55rem' }} onClick={() => handleRoutesSave(user.id)} disabled={editRoutesLoading}>
                            {editRoutesLoading ? <RefreshCw size={12} className="animate-spin" /> : <Check size={12} />}
                          </button>
                          <button className="btn btn-secondary" style={{ padding: '0.3rem 0.55rem' }} onClick={() => setEditRoutesUserId(null)}>
                            <X size={12} />
                          </button>
                          {editRoutesError && <span style={{ fontSize: '0.75rem', color: 'var(--danger)', width: '100%' }}>{editRoutesError}</span>}
                        </div>
                      ) : (
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem' }}>
                          <div
                            style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', color: user.custom_routes ? 'var(--text-secondary)' : 'var(--text-muted)', cursor: 'pointer', padding: '0.3rem 0.6rem', borderRadius: '6px', border: '1px dashed var(--border)', background: 'rgba(255,255,255,0.02)' }}
                            onClick={() => { setEditRoutesUserId(user.id); setEditRoutesValue(user.custom_routes || ''); setEditRoutesError(''); }}
                            title="Özel route düzenle"
                          >
                            <Route size={12} style={{ flexShrink: 0 }} />
                            {user.custom_routes ? <span style={{ fontFamily: 'monospace' }}>{user.custom_routes}</span> : <span>Özel route yok — eklemek için tıkla</span>}
                            <Pencil size={11} style={{ color: 'var(--text-muted)' }} />
                          </div>
                          {user.custom_routes && (
                            <button
                              className="btn btn-danger"
                              style={{ padding: '0.2rem 0.4rem' }}
                              title="Özel route'ları sil"
                              onClick={async () => {
                                try {
                                  await client.put(`/api/users/${user.id}`, { custom_routes: '' });
                                  fetchUsers();
                                } catch (e) { alert(apiError(e, "Özel route'lar silinemedi")); }
                              }}
                            >
                              <X size={11} />
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.75rem' }}>
                      {user.devices.map(device => (
                        <div key={device.id} className="glass-card" style={{ padding: '0.75rem 1rem', minWidth: '220px', flex: '0 0 auto' }}>
                          <div style={{ marginBottom: '0.35rem' }}>
                            {editDeviceName?.deviceId === device.id ? (
                              <div style={{ display: 'flex', gap: '0.3rem', alignItems: 'center' }}>
                                <input
                                  className="form-input"
                                  style={{ padding: '0.25rem 0.5rem', fontSize: '0.82rem', flex: 1 }}
                                  value={editDeviceNameValue}
                                  onChange={e => setEditDeviceNameValue(e.target.value)}
                                  autoFocus
                                  onKeyDown={e => { if (e.key === 'Enter') handleDeviceNameSave(); if (e.key === 'Escape') setEditDeviceName(null); }}
                                />
                                <button className="btn btn-primary" style={{ padding: '0.2rem 0.4rem' }} onClick={handleDeviceNameSave} disabled={editDeviceNameLoading}>
                                  {editDeviceNameLoading ? <RefreshCw size={11} className="animate-spin" /> : <Check size={11} />}
                                </button>
                                <button className="btn btn-secondary" style={{ padding: '0.2rem 0.4rem' }} onClick={() => setEditDeviceName(null)}>
                                  <X size={11} />
                                </button>
                              </div>
                            ) : (
                              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontWeight: 600, fontSize: '0.88rem' }}>
                                  <Laptop size={13} style={{ color: 'var(--accent)' }} />
                                  <span style={{ cursor: 'pointer' }} onClick={() => { setEditDeviceName({ userId: user.id, deviceId: device.id }); setEditDeviceNameValue(device.name); }} title="Adı düzenle">
                                    {device.name}
                                  </span>
                                  <button
                                    onClick={() => { setEditDeviceName({ userId: user.id, deviceId: device.id }); setEditDeviceNameValue(device.name); }}
                                    style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)', padding: 0 }}
                                    title="Cihaz adını düzenle"
                                  >
                                    <Pencil size={11} />
                                  </button>
                                </div>
                                <div style={{ display: 'flex', gap: '0.25rem' }}>
                                  <button
                                    className={`btn ${device.is_active ? 'btn-warning' : 'btn-secondary'}`}
                                    style={{ padding: '0.2rem 0.4rem' }}
                                    title={device.is_active ? 'Devre Dışı Bırak' : 'Aktifleştir'}
                                    onClick={() => handleToggleDevice(user.id, device.id)}
                                  >
                                    {device.is_active ? <PowerOff size={12} /> : <Power size={12} />}
                                  </button>
                                  <button className="btn btn-danger" style={{ padding: '0.2rem 0.4rem' }} onClick={() => handleDeleteDevice(user.id, device.id, device.name)}>
                                    <Trash2 size={12} />
                                  </button>
                                </div>
                              </div>
                            )}
                          </div>
                          <div style={{ fontFamily: 'monospace', fontSize: '0.8rem', color: 'var(--accent)' }}>{device.assigned_ip}</div>
                          <div style={{ fontFamily: 'monospace', fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.1rem' }}>
                            {device.device_username}
                          </div>
                          <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>
                            {device.is_active ? '🟢 Aktif' : '🔴 Pasif'}
                          </div>
                          <button
                            className="btn btn-secondary"
                            style={{ padding: '0.25rem 0.5rem', fontSize: '0.75rem', marginTop: '0.5rem', width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.3rem' }}
                            onClick={() => handleViewDeviceConfig(user.id, device)}
                          >
                            <Download size={11} /> .ovpn İndir
                          </button>
                        </div>
                      ))}
                      <div
                        className="glass-card"
                        style={{ padding: '0.75rem 1rem', minWidth: '160px', flex: '0 0 auto', cursor: 'pointer', border: '1px dashed rgba(255,255,255,0.15)', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.4rem', color: 'var(--text-muted)', fontSize: '0.82rem' }}
                        onClick={() => openAddDevice(user.id, user.full_name || user.email)}
                      >
                        <Plus size={14} /> Cihaz Ekle
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </React.Fragment>
          ))}
        </div>

        {/* Pagination */}
        {totalPages > 1 && (
          <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', gap: '0.5rem', marginTop: '1.25rem' }}>
            <button className="btn btn-secondary" style={{ padding: '0.3rem 0.7rem' }} disabled={page === 0} onClick={() => setPage(p => p - 1)}>
              ‹
            </button>
            <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
              {page + 1} / {totalPages}
            </span>
            <button className="btn btn-secondary" style={{ padding: '0.3rem 0.7rem' }} disabled={page >= totalPages - 1} onClick={() => setPage(p => p + 1)}>
              ›
            </button>
          </div>
        )}
      </div>

      {/* One-time passcode modal — shown on every user creation + regenerate */}
      {otpInfo && (
        <div className="modal-overlay" onClick={closeOtpModal}>
          <div className="glass-card" style={{ width: '100%', maxWidth: '460px', padding: '2rem' }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: '0.75rem', fontWeight: 700 }}>Geçiş Kodu (tek sefer gösterilir)</h3>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)', marginBottom: '1rem' }}>
              {otpInfo.note ?? 'E-posta gönderilemedi (SMTP kapalı veya hatalı).'} Bu kodu <strong>{otpInfo.email}</strong> kullanıcısına iletin — bu pencere kapandıktan sonra kod bir daha gösterilemez.
            </p>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '1.5rem' }}>
              <code style={{ flex: 1, background: 'rgba(0,0,0,0.4)', padding: '0.75rem 1rem', borderRadius: '8px', fontSize: '1.05rem', letterSpacing: '0.5px', userSelect: 'all' }}>{otpInfo.passcode}</code>
              <button
                type="button"
                className={`btn ${otpCopied ? 'btn-accent' : 'btn-secondary'}`}
                style={{ minWidth: '112px', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: '0.3rem' }}
                onClick={() => {
                  navigator.clipboard?.writeText(otpInfo.passcode).then(() => {
                    setOtpCopied(true);
                    setTimeout(() => setOtpCopied(false), 1800);
                  }).catch(() => {});
                }}
              >
                {otpCopied ? <><Check size={13} /> Kopyalandı</> : 'Kopyala'}
              </button>
            </div>
            <button type="button" className="btn btn-primary" style={{ width: '100%' }} onClick={closeOtpModal}>Kapat</button>
          </div>
        </div>
      )}

      {/* Create User Modal */}
      {showCreateModal && (
        <div className="modal-overlay" onClick={() => setShowCreateModal(false)}>
          <div className="glass-card" style={{ width: '100%', maxWidth: '440px', padding: '2rem' }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: '1.5rem', fontWeight: 700 }}>Yeni Kullanıcı Ekle</h3>
            {createError && (
              <div style={{ display: 'flex', gap: '0.5rem', color: 'var(--danger)', background: 'var(--danger-glow)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '8px', marginBottom: '1rem', fontSize: '0.85rem' }}>
                <AlertCircle size={16} style={{ flexShrink: 0, marginTop: '1px' }} /> {createError}
              </div>
            )}
            <form onSubmit={handleCreateUser}>
              <div className="form-group">
                <label className="form-label">Ad Soyad (opsiyonel)</label>
                <input className="form-input" type="text" placeholder="Ahmet Yılmaz" value={newFullName} onChange={e => setNewFullName(e.target.value)} />
              </div>
              <div className="form-group">
                <label className="form-label">E-posta Adresi *</label>
                <input className="form-input" type="email" placeholder="kullanici@sirket.com" value={newEmail} onChange={e => setNewEmail(e.target.value)} required />
              </div>
              <div className="form-group">
                <label className="form-label">Not / Açıklama (opsiyonel)</label>
                <textarea className="form-input" style={{ minHeight: '56px', resize: 'vertical' }} placeholder="ör. departman, lokasyon, cihaz bilgisi..." maxLength={500} value={newNotes} onChange={e => setNewNotes(e.target.value)} />
              </div>
              <div className="form-group" style={{ marginBottom: '1.5rem' }}>
                <label className="form-label">Erişim Profilleri (opsiyonel)</label>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem' }}>
                  {groups.length ? groups.map(g => (
                    <label key={g.id} style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.85rem', color: 'var(--text-secondary)', background: 'rgba(255,255,255,0.04)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.45rem 0.65rem' }}>
                      <input
                        type="checkbox"
                        checked={newGroupIds.includes(String(g.id))}
                        onChange={() => setNewGroupIds(v => toggleStringId(v, String(g.id)))}
                      />
                      {g.name}
                    </label>
                  )) : (
                    <span style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>Henüz profil yok.</span>
                  )}
                </div>
              </div>
              <div className="form-group" style={{ marginBottom: '1.5rem' }}>
                <label className="form-label">Portal Cihaz Yetkileri</label>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                    <input
                      type="checkbox"
                      checked={newPortalCanCreateDevices}
                      onChange={e => setNewPortalCanCreateDevices(e.target.checked)}
                    />
                    Kullanıcı portalda yeni cihaz ekleyebilir
                  </label>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                    <input
                      type="checkbox"
                      checked={newPortalCanDeleteDevices}
                      onChange={e => setNewPortalCanDeleteDevices(e.target.checked)}
                    />
                    Kullanıcı portalda cihaz silebilir
                  </label>
                </div>
              </div>
              <div style={{ display: 'flex', gap: '0.75rem' }}>
                <button type="button" className="btn btn-secondary" style={{ flex: 1 }} onClick={() => setShowCreateModal(false)}>İptal</button>
                <button type="submit" className="btn btn-primary" style={{ flex: 1 }} disabled={createLoading}>
                  {createLoading ? <RefreshCw className="animate-spin" size={16} /> : 'Kullanıcı Oluştur'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Add Device Modal */}
      {addDeviceUserId !== null && (
        <div className="modal-overlay" onClick={closeAddDevice}>
          <div className="glass-card" style={{ width: '100%', maxWidth: '420px', padding: '2rem' }} onClick={e => e.stopPropagation()}>
            <h3 style={{ marginBottom: addDeviceUserLabel ? '0.2rem' : '1.5rem', fontWeight: 700 }}>Cihaz Ekle</h3>
            {addDeviceUserLabel && (
              <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '1.5rem' }}>
                <strong style={{ color: 'var(--text-secondary)' }}>{addDeviceUserLabel}</strong> için yeni cihaz
              </p>
            )}
            {addDeviceError && (
              <div style={{ display: 'flex', gap: '0.5rem', color: 'var(--danger)', background: 'var(--danger-glow)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '8px', marginBottom: '1rem', fontSize: '0.85rem' }}>
                <AlertCircle size={16} style={{ flexShrink: 0, marginTop: '1px' }} /> {addDeviceError}
              </div>
            )}
            <form onSubmit={handleAddDevice}>
              <div className="form-group" style={{ marginBottom: '1.5rem' }}>
                <label className="form-label">Cihaz Adı *</label>
                <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.6rem' }}>
                  {DEVICE_PRESETS.map(({ label, Icon }) => (
                    <button
                      key={label}
                      type="button"
                      className={`btn ${newDeviceName === label ? 'btn-primary' : 'btn-secondary'}`}
                      style={{ flex: 1, gap: '0.4rem', padding: '0.55rem', fontSize: '0.85rem' }}
                      onClick={() => setNewDeviceName(label)}
                    >
                      <Icon size={15} /> {label}
                    </button>
                  ))}
                </div>
                <input className="form-input" type="text" placeholder="ya da kendin yaz — örn: Depo Tableti" value={newDeviceName} onChange={e => setNewDeviceName(e.target.value)} required autoFocus />
                <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.4rem' }}>
                  Cihaz için otomatik bir kullanıcı adı (device_username) ve IP adresi atanacak.
                </p>
              </div>
              <div style={{ display: 'flex', gap: '0.75rem' }}>
                <button type="button" className="btn btn-secondary" style={{ flex: 1 }} onClick={closeAddDevice}>İptal</button>
                <button type="submit" className="btn btn-primary" style={{ flex: 1 }} disabled={addDeviceLoading}>
                  {addDeviceLoading ? <RefreshCw className="animate-spin" size={16} /> : 'Cihaz Ekle'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* User Stats Modal */}
      {(statsLoading || statsModal) && (
        <div className="modal-overlay" onClick={() => { setStatsModal(null); }}>
          <div className="glass-card" style={{ width: '100%', maxWidth: '760px', padding: '2rem', maxHeight: '80vh', display: 'flex', flexDirection: 'column' }} onClick={e => e.stopPropagation()}>
            {statsLoading ? (
              <div style={{ display: 'flex', justifyContent: 'center', padding: '3rem' }}>
                <RefreshCw className="animate-spin" size={24} style={{ color: 'var(--accent)' }} />
              </div>
            ) : statsModal && (
              <>
                <div style={{ marginBottom: '1.25rem' }}>
                  <h3 style={{ fontWeight: 700, marginBottom: '0.15rem' }}>{statsModal.full_name || statsModal.email}</h3>
                  {statsModal.full_name && <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>{statsModal.email}</p>}
                </div>

                <div style={{ display: 'flex', gap: '0.4rem', marginBottom: '1.25rem', flexWrap: 'wrap' }}>
                  <button className={`btn ${statsTab === 'traffic' ? 'btn-accent' : 'btn-secondary'}`} style={{ fontSize: '0.82rem', padding: '0.3rem 0.85rem' }} onClick={() => setStatsTab('traffic')}>
                    Trafik Özeti
                  </button>
                  <button className={`btn ${statsTab === 'days' ? 'btn-accent' : 'btn-secondary'}`} style={{ fontSize: '0.82rem', padding: '0.3rem 0.85rem' }} onClick={() => setStatsTab('days')}>
                    Bağlı Günler
                    {statsModal.daily_usage.length > 0 && <span style={{ marginLeft: '0.4rem', fontSize: '0.75rem', opacity: 0.75 }}>({statsModal.daily_usage.length})</span>}
                  </button>
                  <button className={`btn ${statsTab === 'history' ? 'btn-accent' : 'btn-secondary'}`} style={{ fontSize: '0.82rem', padding: '0.3rem 0.85rem' }} onClick={() => setStatsTab('history')}>
                    Bağlantı Geçmişi
                    {statsModal.connection_logs.length > 0 && <span style={{ marginLeft: '0.4rem', fontSize: '0.75rem', opacity: 0.75 }}>({statsModal.connection_logs.length})</span>}
                  </button>
                </div>

                <div style={{ overflowY: 'auto', flex: 1 }}>
                  {statsTab === 'traffic' && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                      {statsModal.devices_traffic.length === 0 ? (
                        <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem', textAlign: 'center', padding: '2rem' }}>Trafik verisi yok.</p>
                      ) : statsModal.devices_traffic.map(d => (
                        <div key={d.device_id} style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '10px', padding: '0.85rem 1.1rem', display: 'flex', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
                          <div style={{ flex: '1 1 160px' }}>
                            <div style={{ fontWeight: 600, fontSize: '0.88rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                              <span style={{ width: 7, height: 7, borderRadius: '50%', background: d.is_active ? 'var(--success)' : 'var(--text-muted)', display: 'inline-block', flexShrink: 0 }} />
                              {d.device_name}
                            </div>
                            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontFamily: 'monospace', marginTop: '0.15rem' }}>{d.assigned_ip}</div>
                          </div>
                          <div style={{ display: 'flex', gap: '1.25rem' }}>
                            <div style={{ textAlign: 'center' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '0.25rem', color: 'var(--accent)', fontSize: '0.88rem', fontWeight: 600 }}>
                                <ArrowDown size={13} />{formatBytes(d.total_rx)}
                              </div>
                              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>İndirilen</div>
                            </div>
                            <div style={{ textAlign: 'center' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '0.25rem', color: 'var(--primary-hover)', fontSize: '0.88rem', fontWeight: 600 }}>
                                <ArrowUp size={13} />{formatBytes(d.total_tx)}
                              </div>
                              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Yüklenen</div>
                            </div>
                          </div>
                          {d.last_seen_at && (
                            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                              Son: {new Date(d.last_seen_at).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' })}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  {statsTab === 'days' && (
                    <div>
                      {statsModal.daily_usage.length === 0 ? (
                        <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem', textAlign: 'center', padding: '2rem' }}>Günlük bağlantı verisi yok.</p>
                      ) : (
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
                          <thead>
                            <tr style={{ borderBottom: '1px solid var(--border)' }}>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Tarih</th>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Bağlantı</th>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Cihaz</th>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Toplam Trafik</th>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Son Görülme</th>
                            </tr>
                          </thead>
                          <tbody>
                            {statsModal.daily_usage.map(row => (
                              <tr key={`${row.date}-${row.device_id}`} style={{ borderBottom: '1px solid rgba(255,255,255,0.04)' }}>
                                <td style={{ padding: '0.5rem 0.6rem', fontFamily: 'monospace', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                                  {new Date(`${row.date}T00:00:00`).toLocaleDateString('tr-TR')}
                                </td>
                                <td style={{ padding: '0.5rem 0.6rem', color: 'var(--text-primary)', whiteSpace: 'nowrap' }}>
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', fontWeight: 600 }}>
                                    <CalendarDays size={13} style={{ color: 'var(--accent)' }} />
                                    {row.connection_count} kez
                                  </span>
                                </td>
                                <td style={{ padding: '0.5rem 0.6rem' }}>
                                  <div style={{ color: 'var(--accent)', fontWeight: 600 }}>{row.device_name}</div>
                                  <div style={{ color: 'var(--text-muted)', fontSize: '0.72rem', fontFamily: 'monospace', marginTop: '0.1rem' }}>{row.device_username}</div>
                                </td>
                                <td style={{ padding: '0.5rem 0.6rem', whiteSpace: 'nowrap' }}>
                                  <div style={{ fontWeight: 700 }}>{formatBytes(row.total_bytes)}</div>
                                  <div style={{ display: 'flex', gap: '0.65rem', color: 'var(--text-muted)', fontSize: '0.72rem', marginTop: '0.1rem' }}>
                                    <span>↓ {formatBytes(row.rx_bytes)}</span>
                                    <span>↑ {formatBytes(row.tx_bytes)}</span>
                                  </div>
                                </td>
                                <td style={{ padding: '0.5rem 0.6rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                                  {row.last_seen_at ? new Date(row.last_seen_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }) : '—'}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}

                  {statsTab === 'history' && (
                    <div>
                      {statsModal.connection_logs.length === 0 ? (
                        <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem', textAlign: 'center', padding: '2rem' }}>Bağlantı geçmişi yok.</p>
                      ) : (
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
                          <thead>
                            <tr style={{ borderBottom: '1px solid var(--border)' }}>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Zaman</th>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Olay</th>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Cihaz</th>
                              <th style={{ textAlign: 'left', padding: '0.4rem 0.6rem', color: 'var(--text-muted)', fontWeight: 600 }}>Detay</th>
                            </tr>
                          </thead>
                          <tbody>
                            {statsModal.connection_logs.map(log => (
                              <tr key={log.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.04)' }}>
                                <td style={{ padding: '0.45rem 0.6rem', fontFamily: 'monospace', fontSize: '0.78rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                                  {new Date(log.timestamp).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'medium' })}
                                </td>
                                <td style={{ padding: '0.45rem 0.6rem' }}>
                                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.3rem', fontWeight: 600, color: log.event_type === 'VPN_CONNECT' ? 'var(--success)' : 'var(--danger)' }}>
                                    {log.event_type === 'VPN_CONNECT' ? <Wifi size={12} /> : <WifiOff size={12} />}
                                    {log.event_type === 'VPN_CONNECT' ? 'Bağlandı' : 'Koptu'}
                                  </span>
                                </td>
                                <td style={{ padding: '0.45rem 0.6rem', color: 'var(--accent)' }}>{log.device_name || '—'}</td>
                                <td style={{ padding: '0.45rem 0.6rem', color: 'var(--text-muted)', maxWidth: '200px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{log.details || '—'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}
                </div>

                <div style={{ marginTop: '1.25rem', textAlign: 'right' }}>
                  <button className="btn btn-secondary" onClick={() => setStatsModal(null)}>Kapat</button>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* .ovpn Config Modal */}
      {ovpnModal && (
        <div className="modal-overlay" onClick={() => setOvpnModal(null)}>
          <div className="glass-card" style={{ width: '100%', maxWidth: '580px', padding: '2rem' }} onClick={e => e.stopPropagation()}>
            <h3 style={{ fontWeight: 700, marginBottom: '0.15rem' }}>{ovpnModal.deviceName}</h3>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1.25rem' }}>OpenVPN bağlantı paketi hazır.</p>

            {/* Platform sekmeleri */}
            <div style={{ display: 'flex', gap: '0.35rem', marginBottom: '1rem', flexWrap: 'wrap' }}>
              {(['windows', 'macos', 'linux', 'ios', 'android'] as const).map(p => (
                <button
                  key={p}
                  className={`btn ${installTab === p ? 'btn-accent' : 'btn-secondary'}`}
                  style={{ padding: '0.3rem 0.7rem', fontSize: '0.78rem' }}
                  onClick={() => setInstallTab(p)}
                >
                  {{ windows: '🪟 Windows', macos: ' macOS', linux: '🐧 Linux', ios: ' iOS', android: '🤖 Android' }[p]}
                </button>
              ))}
            </div>

            {/* Platform kurulum talimatları */}
            <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '1rem', marginBottom: '1rem', fontSize: '0.83rem', lineHeight: 1.65 }}>
              {installTab === 'windows' && (
                <ol style={{ margin: 0, paddingLeft: '1.2rem', color: 'var(--text-secondary)' }}>
                  <li>OpenVPN GUI indirin ve kurun: <a href="https://openvpn.net/community-downloads/" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>openvpn.net/community-downloads</a></li>
                  <li style={{ marginTop: '0.4rem' }}><strong style={{ color: 'var(--text-primary)' }}>{ovpnModal.filename}</strong> dosyasını şuraya kopyalayın:<br /><code style={{ fontSize: '0.78rem', color: 'var(--accent)' }}>C:\Users\&lt;kullanıcı&gt;\OpenVPN\config\</code></li>
                  <li style={{ marginTop: '0.4rem' }}>Sistem tepsisindeki OpenVPN ikonuna sağ tıklayın → <strong>Connect</strong></li>
                  <li style={{ marginTop: '0.4rem' }}>Giriş: kullanıcı adı otomatik dolu gelir, şifre = portal geçiş kodunuz</li>
                </ol>
              )}
              {installTab === 'macos' && (
                <div style={{ color: 'var(--text-secondary)' }}>
                  <p style={{ margin: '0 0 0.5rem' }}><strong style={{ color: 'var(--text-primary)' }}>Seçenek A — Tunnelblick</strong> (önerilen):</p>
                  <p style={{ margin: '0 0 0.35rem', paddingLeft: '0.8rem' }}>
                    <a href="https://tunnelblick.net/downloads.html" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>tunnelblick.net/downloads.html</a>
                    &nbsp;— İndir, kur, <strong>{ovpnModal.filename}</strong> dosyasını Tunnelblick ikonuna sürükleyin.
                  </p>
                  <p style={{ margin: '0.75rem 0 0.5rem' }}><strong style={{ color: 'var(--text-primary)' }}>Seçenek B — OpenVPN Connect</strong>:</p>
                  <p style={{ margin: 0, paddingLeft: '0.8rem' }}>
                    <a href="https://apps.apple.com/app/openvpn-connect/id590379981" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>App Store → OpenVPN Connect</a>
                    &nbsp;— Profili içe aktar.
                  </p>
                </div>
              )}
              {installTab === 'linux' && (
                <div style={{ color: 'var(--text-secondary)' }}>
                  <p style={{ margin: '0 0 0.4rem' }}>Debian / Ubuntu:</p>
                  <pre style={{ background: 'rgba(0,0,0,0.25)', borderRadius: '6px', padding: '0.6rem 0.8rem', fontSize: '0.78rem', margin: '0 0 0.75rem', color: 'var(--accent)' }}>sudo apt update && sudo apt install -y openvpn</pre>
                  <p style={{ margin: '0 0 0.4rem' }}>RHEL / Fedora:</p>
                  <pre style={{ background: 'rgba(0,0,0,0.25)', borderRadius: '6px', padding: '0.6rem 0.8rem', fontSize: '0.78rem', margin: '0 0 0.75rem', color: 'var(--accent)' }}>sudo dnf install -y openvpn</pre>
                  <p style={{ margin: '0 0 0.4rem' }}>Bağlanmak için:</p>
                  <pre style={{ background: 'rgba(0,0,0,0.25)', borderRadius: '6px', padding: '0.6rem 0.8rem', fontSize: '0.78rem', margin: 0, color: 'var(--accent)' }}>sudo openvpn --config {ovpnModal.filename}</pre>
                </div>
              )}
              {installTab === 'ios' && (
                <div style={{ color: 'var(--text-secondary)' }}>
                  <ol style={{ margin: 0, paddingLeft: '1.2rem' }}>
                    <li>App Store'dan <a href="https://apps.apple.com/app/openvpn-connect/id590379981" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>OpenVPN Connect</a> indirin.</li>
                    <li style={{ marginTop: '0.4rem' }}>Portale mobil tarayıcıdan girin, cihazınızı bulun ve <strong>.ovpn</strong> dosyasını indirin.</li>
                    <li style={{ marginTop: '0.4rem' }}>"OpenVPN Connect ile Aç" seçeneğini seçin → profili içe aktarın.</li>
                    <li style={{ marginTop: '0.4rem' }}>Giriş: şifre = portal geçiş kodunuz</li>
                  </ol>
                </div>
              )}
              {installTab === 'android' && (
                <div style={{ color: 'var(--text-secondary)' }}>
                  <ol style={{ margin: 0, paddingLeft: '1.2rem' }}>
                    <li>Play Store'dan <a href="https://play.google.com/store/apps/details?id=net.openvpn.openvpn" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>OpenVPN Connect</a> indirin.</li>
                    <li style={{ marginTop: '0.4rem' }}>Portale mobil tarayıcıdan girin, cihazınızı bulun ve <strong>.ovpn</strong> dosyasını indirin.</li>
                    <li style={{ marginTop: '0.4rem' }}>Dosyayı paylaş → OpenVPN Connect ile aç → profili içe aktarın.</li>
                    <li style={{ marginTop: '0.4rem' }}>Giriş: şifre = portal geçiş kodunuz</li>
                  </ol>
                </div>
              )}
            </div>

            {/* Config önizleme (katlanabilir) */}
            <details style={{ marginBottom: '1rem' }}>
              <summary style={{ fontSize: '0.8rem', color: 'var(--text-muted)', cursor: 'pointer', userSelect: 'none' }}>Config içeriği</summary>
              <pre style={{ background: 'rgba(0,0,0,0.3)', borderRadius: '8px', padding: '0.75rem', fontSize: '0.73rem', fontFamily: 'monospace', overflowX: 'auto', color: 'var(--text-secondary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all', maxHeight: '200px', overflowY: 'auto', marginTop: '0.5rem' }}>
                {ovpnModal.content}
              </pre>
            </details>

            {/* Butonlar */}
            <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
              {(installTab === 'windows' || installTab === 'macos' || installTab === 'linux') && (
                <button
                  className="btn btn-primary"
                  style={{ flex: 1, minWidth: '140px' }}
                  onClick={() => downloadAdminPackage(ovpnModal.userId, ovpnModal.deviceId, ovpnModal.deviceUsername)}
                >
                  <Download size={14} style={{ marginRight: '0.35rem' }} /> ZIP Paketi İndir
                </button>
              )}
              <button
                className="btn btn-secondary"
                style={{ flex: 1, minWidth: '120px' }}
                onClick={() => downloadOvpn(ovpnModal.content, ovpnModal.filename)}
              >
                <Download size={14} style={{ marginRight: '0.35rem' }} /> .ovpn İndir
              </button>
              <button className="btn btn-secondary" style={{ flex: '0 0 auto', padding: '0.45rem 1rem' }} onClick={() => setOvpnModal(null)}>Kapat</button>
            </div>
          </div>
        </div>
      )}
    </Layout>
  );
};

export default Users;
