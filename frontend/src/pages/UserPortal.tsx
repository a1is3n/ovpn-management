import React, { useState, useEffect, useCallback } from 'react';
import client, { apiError } from '../api/client';
import { useAuth } from '../contexts/AuthContext';
import {
  Laptop, Plus, Download, RefreshCw, Trash2,
  Shield, LogOut, AlertCircle, Copy, Check
} from 'lucide-react';
import { BRAND } from '../brand';

interface Device {
  id: number;
  name: string;
  device_username: string;
  assigned_ip: string;
  is_active: boolean;
  last_seen_at: string | null;
}

interface UserProfile {
  id: number;
  email: string;
  full_name: string | null;
  is_active: boolean;
  group_id: number | null;
  portal_can_create_devices: boolean;
  portal_can_delete_devices: boolean;
  devices: Device[];
}

interface OvpnConfig {
  device: Device;
  filename: string;
  content: string;
  note: string;
}

const UserPortal: React.FC = () => {
  const { peerLogout } = useAuth();
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [showAddDevice, setShowAddDevice] = useState(false);
  const [newDeviceName, setNewDeviceName] = useState('');
  const [addLoading, setAddLoading] = useState(false);
  const [addError, setAddError] = useState('');
  const [configModal, setConfigModal] = useState<OvpnConfig | null>(null);
  const [copiedUsername, setCopiedUsername] = useState(false);
  const [installTab, setInstallTab] = useState<'windows' | 'macos' | 'linux' | 'ios' | 'android'>('windows');
  // Embedded-credentials download: the passcode is stored only as a hash, so it
  // has to be typed again here — this is the one moment it can be embedded.
  const [embedPasscode, setEmbedPasscode] = useState('');
  const [embedLoading, setEmbedLoading] = useState(false);
  const [embedError, setEmbedError] = useState('');
  const canCreateDevices = Boolean(profile?.portal_can_create_devices);
  const canDeleteDevices = Boolean(profile?.portal_can_delete_devices);

  const fetchProfile = useCallback(async () => {
    try {
      const res = await client.get('/api/portal/me');
      setProfile(res.data);
    } catch (e) { console.error(e); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { fetchProfile(); }, [fetchProfile]);

  const openConfigModal = async (device: Device) => {
    try {
      const res = await client.get(`/api/portal/devices/${device.id}/config`);
      setConfigModal({
        device,
        filename: res.data.filename,
        content: res.data.content,
        note: res.data.note,
      });
      setCopiedUsername(false);
      setInstallTab('windows');
      setEmbedPasscode('');
      setEmbedError('');
    } catch (err: unknown) {
      alert(apiError(err, 'Yapılandırma alınamadı'));
    }
  };

  const downloadPortalPackage = async (deviceId: number, deviceUsername: string) => {
    try {
      const res = await client.get(`/api/portal/devices/${deviceId}/package`, { responseType: 'blob' });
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

  const handleAddDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    setAddError('');
    setAddLoading(true);
    try {
      const res = await client.post('/api/portal/devices', { name: newDeviceName });
      const newDevice: Device = res.data;
      setShowAddDevice(false);
      setNewDeviceName('');
      await fetchProfile();
      await openConfigModal(newDevice);
    } catch (err: unknown) {
      setAddError(apiError(err, 'Cihaz eklenemedi'));
    } finally {
      setAddLoading(false);
    }
  };

  const downloadEmbedded = async (device: Device) => {
    if (!embedPasscode.trim()) { setEmbedError('Geçiş kodunuzu girin.'); return; }
    setEmbedLoading(true); setEmbedError('');
    try {
      const res = await client.post(`/api/portal/devices/${device.id}/config-embedded`,
                                    { passcode: embedPasscode });
      const blob = new Blob([res.data.content], { type: 'application/x-openvpn-profile' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = res.data.filename; a.click();
      URL.revokeObjectURL(url);
      setEmbedPasscode('');
    } catch (e) {
      setEmbedError(apiError(e, 'Gömülü profil indirilemedi.'));
    } finally {
      setEmbedLoading(false);
    }
  };

  const handleDownload = (config: OvpnConfig) => {
    const blob = new Blob([config.content], { type: 'application/x-openvpn-profile' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = config.filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyUsername = (username: string) => {
    navigator.clipboard?.writeText(username).then(() => {
      setCopiedUsername(true);
      setTimeout(() => setCopiedUsername(false), 1800);
    }).catch(() => {});
  };

  const handleDeleteDevice = async (device: Device) => {
    if (!canDeleteDevices) return;
    if (!confirm(`"${device.name}" cihazını silmek istiyor musunuz?`)) return;
    try {
      await client.delete(`/api/portal/devices/${device.id}`);
      await fetchProfile();
    } catch (e) { alert(apiError(e, 'Cihaz silinemedi')); }
  };

  const handleLogout = () => { peerLogout(); window.location.href = '/portal/login'; };

  if (loading) return (
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '100vh' }}>
      <RefreshCw className="animate-spin" size={28} style={{ color: 'var(--accent)' }} />
    </div>
  );

  return (
    <div style={{ minHeight: '100vh', padding: '2rem', maxWidth: '900px', margin: '0 auto' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <div style={{ width: '40px', height: '40px', background: 'linear-gradient(135deg, var(--primary), var(--accent))', borderRadius: '10px', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Shield size={20} />
          </div>
          <div>
            <div style={{ fontFamily: 'var(--font-logo)', fontWeight: 700, fontSize: '1.1rem' }}>{BRAND} Portal</div>
            <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>{profile?.email}</div>
          </div>
        </div>
        <button className="btn btn-secondary" style={{ padding: '0.4rem 0.75rem', fontSize: '0.8rem' }} onClick={handleLogout}>
          <LogOut size={14} style={{ marginRight: '0.4rem' }} /> Çıkış
        </button>
      </div>

      {/* Info banner */}
      <div className="glass-card" style={{ padding: '0.75rem 1.25rem', marginBottom: '1.5rem', display: 'flex', gap: '0.75rem', alignItems: 'center', borderLeft: '3px solid var(--accent)' }}>
        <Shield size={16} style={{ color: 'var(--accent)', flexShrink: 0 }} />
        <span style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
          <strong style={{ color: 'var(--accent)' }}>Bağlantı:</strong> .ovpn dosyasını OpenVPN istemcisine aktarın. Bağlanırken
          {' '}<strong>kullanıcı adı</strong> olarak cihaz adınızı (device_username), <strong>şifre</strong> olarak portal geçiş kodunuzu kullanın.
        </span>
      </div>

      {/* Device grid header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
        <h3 style={{ fontWeight: 700, fontSize: '1.1rem' }}>Cihazlarım ({profile?.devices.length || 0})</h3>
        {canCreateDevices && (
          <button className="btn btn-primary" onClick={() => { setShowAddDevice(true); setAddError(''); setNewDeviceName(''); }}>
            <Plus size={15} style={{ marginRight: '0.4rem' }} /> Yeni Cihaz
          </button>
        )}
      </div>

      {/* Device cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: '1rem' }}>
        {profile?.devices.map(device => (
          <div key={device.id} className="glass-card" style={{ padding: '1.25rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '0.75rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Laptop size={18} style={{ color: 'var(--accent)' }} />
                <span style={{ fontWeight: 700 }}>{device.name}</span>
              </div>
              <span className={`status-pill ${device.is_active ? 'online' : 'offline'}`} style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}>
                <span className="status-indicator-dot"></span>
                {device.is_active ? 'Aktif' : 'Pasif'}
              </span>
            </div>
            <div style={{ fontFamily: 'monospace', fontSize: '0.85rem', color: 'var(--accent)', marginBottom: '0.25rem' }}>{device.assigned_ip}</div>
            <div style={{ fontFamily: 'monospace', fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '1rem', wordBreak: 'break-all' }}>
              {device.device_username}
            </div>
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <button className="btn btn-accent" style={{ flex: 1, padding: '0.4rem', fontSize: '0.8rem' }} onClick={() => openConfigModal(device)}>
                <Download size={13} style={{ marginRight: '0.3rem' }} /> .ovpn
              </button>
              {canDeleteDevices && (
                <button className="btn btn-danger" style={{ padding: '0.4rem 0.6rem' }} onClick={() => handleDeleteDevice(device)}>
                  <Trash2 size={13} />
                </button>
              )}
            </div>
          </div>
        ))}
        {(!profile?.devices.length) && (
          <div style={{ gridColumn: '1 / -1', textAlign: 'center', padding: '3rem', color: 'var(--text-muted)' }}>
            Henüz cihaz eklenmedi.
          </div>
        )}
      </div>

      {/* Add Device Modal */}
      {showAddDevice && canCreateDevices && (
        <div className="modal-overlay" onClick={() => setShowAddDevice(false)}>
          <div className="glass-card" style={{ width: '100%', maxWidth: '420px', padding: '2rem' }} onClick={e => e.stopPropagation()}>
            <h3 style={{ fontWeight: 700, marginBottom: '0.5rem' }}>Yeni Cihaz Ekle</h3>
            <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '1.5rem' }}>Cihaz için otomatik bir kullanıcı adı ve IP adresi atanacak.</p>
            {addError && (
              <div style={{ display: 'flex', gap: '0.5rem', color: 'var(--danger)', background: 'var(--danger-glow)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '8px', marginBottom: '1rem', fontSize: '0.85rem' }}>
                <AlertCircle size={16} style={{ flexShrink: 0 }} /> {addError}
              </div>
            )}
            <form onSubmit={handleAddDevice}>
              <div className="form-group" style={{ marginBottom: '1.5rem' }}>
                <label className="form-label">Cihaz Adı *</label>
                <input className="form-input" type="text" placeholder="Örn: İş Bilgisayarı" value={newDeviceName} onChange={e => setNewDeviceName(e.target.value)} required autoFocus />
              </div>
              <div style={{ display: 'flex', gap: '0.75rem' }}>
                <button type="button" className="btn btn-secondary" style={{ flex: 1 }} onClick={() => setShowAddDevice(false)}>İptal</button>
                <button type="submit" className="btn btn-primary" style={{ flex: 1 }} disabled={addLoading}>
                  {addLoading ? <><RefreshCw className="animate-spin" size={15} style={{ marginRight: '0.4rem' }} />Ekleniyor...</> : 'Cihaz Ekle'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* .ovpn Config Modal */}
      {configModal && (
        <div className="modal-overlay" onClick={() => setConfigModal(null)}>
          <div className="glass-card" style={{ width: '100%', maxWidth: '560px', padding: '2rem' }} onClick={e => e.stopPropagation()}>
            <h3 style={{ fontWeight: 700, marginBottom: '0.1rem' }}>{configModal.device.name}</h3>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1rem' }}>{configModal.device.assigned_ip} — OpenVPN bağlantı paketi hazır.</p>

            {/* Bağlantı kullanıcı adı */}
            <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.75rem 1rem', marginBottom: '1rem' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginBottom: '0.3rem', textTransform: 'uppercase', letterSpacing: '0.5px' }}>VPN Kullanıcı Adı</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <code style={{ flex: 1, fontFamily: 'monospace', fontSize: '0.85rem', color: 'var(--accent)', wordBreak: 'break-all' }}>
                  {configModal.device.device_username}
                </code>
                <button className="btn btn-secondary" style={{ padding: '0.3rem 0.5rem' }} title="Kopyala" onClick={() => handleCopyUsername(configModal.device.device_username)}>
                  {copiedUsername ? <Check size={13} /> : <Copy size={13} />}
                </button>
              </div>
              <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)', marginTop: '0.5rem' }}>{configModal.note}</div>
            </div>

            {/* Platform sekmeleri */}
            <div style={{ display: 'flex', gap: '0.35rem', marginBottom: '0.85rem', flexWrap: 'wrap' }}>
              {(['windows', 'macos', 'linux', 'ios', 'android'] as const).map(p => (
                <button
                  key={p}
                  className={`btn ${installTab === p ? 'btn-accent' : 'btn-secondary'}`}
                  style={{ padding: '0.3rem 0.65rem', fontSize: '0.76rem' }}
                  onClick={() => setInstallTab(p)}
                >
                  {{ windows: '🪟 Windows', macos: ' macOS', linux: '🐧 Linux', ios: ' iOS', android: '🤖 Android' }[p]}
                </button>
              ))}
            </div>

            {/* Kurulum talimatları */}
            <div style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border)', borderRadius: '8px', padding: '0.9rem 1rem', marginBottom: '1rem', fontSize: '0.82rem', lineHeight: 1.65 }}>
              {installTab === 'windows' && (
                <ol style={{ margin: 0, paddingLeft: '1.2rem', color: 'var(--text-secondary)' }}>
                  <li>OpenVPN GUI indirin ve kurun: <a href="https://openvpn.net/community-downloads/" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>openvpn.net/community-downloads</a></li>
                  <li style={{ marginTop: '0.4rem' }}><strong style={{ color: 'var(--text-primary)' }}>{configModal.filename}</strong> dosyasını şuraya kopyalayın:<br /><code style={{ fontSize: '0.77rem', color: 'var(--accent)' }}>C:\Users\&lt;kullanıcı&gt;\OpenVPN\config\</code></li>
                  <li style={{ marginTop: '0.4rem' }}>Sistem tepsisi → OpenVPN ikonu → sağ tık → <strong>Connect</strong></li>
                  <li style={{ marginTop: '0.4rem' }}>Şifre = portal geçiş kodunuz</li>
                </ol>
              )}
              {installTab === 'macos' && (
                <div style={{ color: 'var(--text-secondary)' }}>
                  <p style={{ margin: '0 0 0.4rem' }}><strong style={{ color: 'var(--text-primary)' }}>Tunnelblick</strong> (önerilen): <a href="https://tunnelblick.net/downloads.html" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>tunnelblick.net</a> — indirin, <strong>{configModal.filename}</strong> dosyasını ikona sürükleyin.</p>
                  <p style={{ margin: 0 }}><strong style={{ color: 'var(--text-primary)' }}>OpenVPN Connect</strong>: <a href="https://apps.apple.com/app/openvpn-connect/id590379981" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>App Store</a> — profili içe aktarın.</p>
                </div>
              )}
              {installTab === 'linux' && (
                <div style={{ color: 'var(--text-secondary)' }}>
                  <p style={{ margin: '0 0 0.35rem' }}>Debian/Ubuntu: <code style={{ color: 'var(--accent)', fontSize: '0.78rem' }}>sudo apt install openvpn</code></p>
                  <p style={{ margin: '0 0 0.35rem' }}>RHEL/Fedora: <code style={{ color: 'var(--accent)', fontSize: '0.78rem' }}>sudo dnf install openvpn</code></p>
                  <p style={{ margin: 0 }}>Bağlan: <code style={{ color: 'var(--accent)', fontSize: '0.78rem' }}>sudo openvpn --config {configModal.filename}</code></p>
                </div>
              )}
              {installTab === 'ios' && (
                <ol style={{ margin: 0, paddingLeft: '1.2rem', color: 'var(--text-secondary)' }}>
                  <li>App Store'dan <a href="https://apps.apple.com/app/openvpn-connect/id590379981" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>OpenVPN Connect</a> indirin.</li>
                  <li style={{ marginTop: '0.4rem' }}>Bu sayfadan <strong>.ovpn İndir</strong> butonuna tıklayın.</li>
                  <li style={{ marginTop: '0.4rem' }}>"OpenVPN Connect ile Aç" → profili içe aktarın.</li>
                  <li style={{ marginTop: '0.4rem' }}>Şifre = portal geçiş kodunuz</li>
                </ol>
              )}
              {installTab === 'android' && (
                <ol style={{ margin: 0, paddingLeft: '1.2rem', color: 'var(--text-secondary)' }}>
                  <li>Play Store'dan <a href="https://play.google.com/store/apps/details?id=net.openvpn.openvpn" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>OpenVPN Connect</a> indirin.</li>
                  <li style={{ marginTop: '0.4rem' }}>Bu sayfadan <strong>.ovpn İndir</strong> butonuna tıklayın.</li>
                  <li style={{ marginTop: '0.4rem' }}>Dosyayı OpenVPN Connect ile açın → profili içe aktarın.</li>
                  <li style={{ marginTop: '0.4rem' }}>Şifre = portal geçiş kodunuz</li>
                </ol>
              )}
            </div>

            {/* Parolası gömülü profil — klavyesiz cihazlar (el terminali) için */}
            <details style={{ marginBottom: '1rem', background: 'rgba(245,158,11,0.07)', border: '1px solid rgba(245,158,11,0.25)', borderRadius: '10px', padding: '0.75rem 1rem' }}>
              <summary style={{ fontSize: '0.82rem', cursor: 'pointer', userSelect: 'none', color: '#f59e0b', fontWeight: 600 }}>
                Parolası gömülü profil (el terminali / klavyesiz cihaz)
              </summary>
              <p style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: 1.6, margin: '0.75rem 0' }}>
                Bu profil kullanıcı adını ve geçiş kodunu içinde taşır, cihazda şifre sorulmaz.
                <strong style={{ color: '#f59e0b' }}> Dosya tek başına VPN erişimi verir</strong> — yalnızca
                güvendiğiniz cihaza aktarın, aktardıktan sonra bilgisayarınızdaki kopyayı silin.
                Geçiş kodunuz kayıtlı olmadığı için indirmek üzere bir kez girmeniz gerekir.
              </p>
              {embedError && (
                <div style={{ fontSize: '0.78rem', color: 'var(--danger)', marginBottom: '0.5rem' }}>{embedError}</div>
              )}
              <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                <input
                  className="form-input"
                  type="password"
                  autoComplete="current-password"
                  placeholder="Geçiş kodunuz"
                  style={{ flex: 1, minWidth: '160px' }}
                  value={embedPasscode}
                  onChange={e => setEmbedPasscode(e.target.value)}
                />
                <button className="btn btn-secondary" disabled={embedLoading}
                        onClick={() => downloadEmbedded(configModal.device)}>
                  {embedLoading ? <RefreshCw size={13} className="animate-spin" /> : <Download size={13} />}
                  <span style={{ marginLeft: '0.3rem' }}>Gömülü .ovpn</span>
                </button>
              </div>
            </details>

            {/* Config önizleme */}
            <details style={{ marginBottom: '1rem' }}>
              <summary style={{ fontSize: '0.78rem', color: 'var(--text-muted)', cursor: 'pointer', userSelect: 'none' }}>Config içeriği</summary>
              <pre style={{ background: 'rgba(0,0,0,0.3)', borderRadius: '8px', padding: '0.75rem', fontSize: '0.72rem', fontFamily: 'monospace', overflowX: 'auto', color: 'var(--text-secondary)', whiteSpace: 'pre-wrap', wordBreak: 'break-all', maxHeight: '200px', overflowY: 'auto', marginTop: '0.5rem' }}>
                {configModal.content}
              </pre>
            </details>

            {/* Butonlar */}
            <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
              {(installTab === 'windows' || installTab === 'macos' || installTab === 'linux') && (
                <button
                  className="btn btn-primary"
                  style={{ flex: 1, minWidth: '140px' }}
                  onClick={() => downloadPortalPackage(configModal.device.id, configModal.device.device_username)}
                >
                  <Download size={14} style={{ marginRight: '0.35rem' }} /> ZIP Paketi İndir
                </button>
              )}
              <button className="btn btn-secondary" style={{ flex: 1, minWidth: '110px' }} onClick={() => handleDownload(configModal)}>
                <Download size={14} style={{ marginRight: '0.35rem' }} /> .ovpn İndir
              </button>
              <button className="btn btn-secondary" style={{ flex: '0 0 auto', padding: '0.45rem 1rem' }} onClick={() => setConfigModal(null)}>Kapat</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default UserPortal;
