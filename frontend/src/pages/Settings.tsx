import React, { useState, useEffect, useCallback } from 'react';
import Layout from '../components/Layout';
import client, { apiError } from '../api/client';
import { useAuth } from '../contexts/AuthContext';
import { QRCodeSVG } from 'qrcode.react';
import {
  Settings as SettingsIcon,
  Mail,
  CheckCircle,
  AlertCircle,
  RefreshCw,
  Send,
  Shield,
  UserCog,
  Trash2,
  Crown,
  UserPlus,
  User,
  Lock,
  Smartphone,
  ShieldCheck,
  ShieldOff,
  Download,
  KeyRound,
  FileKey,
} from 'lucide-react';
import { BRAND, BRAND_SLUG } from '../brand';

interface AdminPageProps {
  currentView: string;
  onViewChange: (view: string) => void;
}

const Settings: React.FC<AdminPageProps> = ({ currentView, onViewChange }) => {
  const { admin } = useAuth();
  const isMaster = admin?.role === 'master';
  // Admin management (master only)
  const [admins, setAdmins] = useState<{ id: number; username: string; role: string; is_active: boolean; totp_enabled: boolean }[]>([]);
  const [newAdminUser, setNewAdminUser] = useState('');
  const [newAdminPass, setNewAdminPass] = useState('');
  const [newAdminEmail, setNewAdminEmail] = useState('');
  const [newAdminRole, setNewAdminRole] = useState('admin');
  const [adminMgmtLoading, setAdminMgmtLoading] = useState(false);
  const [adminMgmtMsg, setAdminMgmtMsg] = useState('');
  const [adminMgmtErr, setAdminMgmtErr] = useState('');

  // OpenVPN configuration
  const [vpnDns, setVpnDns] = useState<string>('');
  const [vpnRoutes, setVpnRoutes] = useState<string>('');
  const [openvpnEndpoint, setOpenvpnEndpoint] = useState<string>('');
  const [openvpnPort, setOpenvpnPort] = useState<string>('1194');
  const [openvpnProto, setOpenvpnProto] = useState<string>('udp');
  const [caCert, setCaCert] = useState<string>('');
  const [tlsAuthKey, setTlsAuthKey] = useState<string>('');
  const [hasCaCert, setHasCaCert] = useState<boolean>(false);
  const [hasTlsAuthKey, setHasTlsAuthKey] = useState<boolean>(false);
  const [ovpnSaving, setOvpnSaving] = useState(false);
  const [ovpnSuccess, setOvpnSuccess] = useState('');
  const [ovpnError, setOvpnError] = useState('');

  const [smtpHost, setSmtpHost] = useState<string>('');
  const [smtpPort, setSmtpPort] = useState<string>('587');
  const [smtpUsername, setSmtpUsername] = useState<string>('');
  const [smtpPassword, setSmtpPassword] = useState<string>('');
  const [smtpSender, setSmtpSender] = useState<string>('');
  const [portalUrl, setPortalUrl] = useState<string>('');
  const [hasPassword, setHasPassword] = useState<boolean>(false);

  const [testRecipient, setTestRecipient] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(true);

  // Password change state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwLoading, setPwLoading] = useState(false);
  const [pwSuccess, setPwSuccess] = useState('');
  const [pwError, setPwError] = useState('');

  // Email change state
  const [adminEmail, setAdminEmail] = useState('');
  const [emailPassword, setEmailPassword] = useState('');
  const [emailLoading, setEmailLoading] = useState(false);
  const [emailSuccess, setEmailSuccess] = useState('');
  const [emailError, setEmailError] = useState('');

  // TOTP state
  const [totpSetupData, setTotpSetupData] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [totpLoading, setTotpLoading] = useState(false);
  const [totpMsg, setTotpMsg] = useState('');
  const [totpErr, setTotpErr] = useState('');
  const [totpDisableCode, setTotpDisableCode] = useState('');
  const [showDisable2fa, setShowDisable2fa] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  // Username change state
  const [newUsername, setNewUsername] = useState('');
  const [usernamePassword, setUsernamePassword] = useState('');
  const [unLoading, setUnLoading] = useState(false);
  const [unSuccess, setUnSuccess] = useState('');
  const [unError, setUnError] = useState('');
  const [isSaving, setIsSaving] = useState<boolean>(false);
  const [isTesting, setIsTesting] = useState<boolean>(false);

  const [successMsg, setSuccessMsg] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string>('');
  const [testSuccessMsg, setTestSuccessMsg] = useState<string>('');
  const [testErrorMsg, setTestErrorMsg] = useState<string>('');

  const loadAdmins = useCallback(async () => {
    try {
      const res = await client.get('/api/admin/users');
      setAdmins(res.data);
    } catch { /* non-master: 403, ignore */ }
  }, []);

  const loadSettings = useCallback(async () => {
    setIsLoading(true);
    try {
      const res = await client.get('/api/settings');
      const data = res.data;
      setVpnDns(data.vpn_dns_servers || '');
      setVpnRoutes(data.vpn_routes || '');
      setOpenvpnEndpoint(data.openvpn_endpoint || '');
      setOpenvpnPort(data.openvpn_port || '1194');
      setOpenvpnProto(data.openvpn_proto || 'udp');
      setHasCaCert(data.has_ca_cert || false);
      setHasTlsAuthKey(data.has_tls_auth_key || false);
      setCaCert(''); // never returned by API — cleared, paste to replace
      setTlsAuthKey('');
      setAdminEmail(admin?.email || '');
      setSmtpHost(data.smtp_host || '');
      setSmtpPort(data.smtp_port || '587');
      setSmtpUsername(data.smtp_username || '');
      setSmtpSender(data.smtp_sender || '');
      setPortalUrl(data.portal_url || window.location.origin + '/portal');
      setHasPassword(data.has_password || false);
      setSmtpPassword(''); // Clear display of password input
    } catch {
      setErrorMsg("Sistem ayarları yüklenirken hata oluştu.");
    } finally {
      setIsLoading(false);
    }
  }, [admin]);

  useEffect(() => {
    loadSettings();
    loadAdmins();
  }, [loadSettings, loadAdmins]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsSaving(true);
    setSuccessMsg('');
    setErrorMsg('');

    try {
      await client.put('/api/settings', {
        smtp_host: smtpHost.trim(),
        smtp_port: smtpPort.trim(),
        smtp_username: smtpUsername.trim(),
        smtp_password: smtpPassword, // Empty string means keep existing
        smtp_sender: smtpSender.trim(),
        portal_url: portalUrl.trim()
      });

      setSuccessMsg("Sistem ayarları başarıyla kaydedildi.");
      loadSettings(); // Reload to refresh password status
    } catch (err: unknown) {
      setErrorMsg(apiError(err, "Ayarlar kaydedilemedi."));
    } finally {
      setIsSaving(false);
    }
  };

  const handleSaveEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    setEmailError(''); setEmailSuccess('');
    if (!emailPassword) { setEmailError('Mevcut şifrenizi girin.'); return; }
    setEmailLoading(true);
    try {
      await client.put('/api/admin/me/email', { email: adminEmail.trim(), current_password: emailPassword });
      setEmailSuccess('E-posta adresi kaydedildi.');
      setEmailPassword('');
    } catch (err: unknown) {
      setEmailError(apiError(err, 'Kaydedilemedi.'));
    } finally { setEmailLoading(false); }
  };

  const handleChangeUsername = async (e: React.FormEvent) => {
    e.preventDefault();
    setUnError(''); setUnSuccess('');
    setUnLoading(true);
    try {
      await client.post('/api/admin/change-username', { new_username: newUsername.trim(), current_password: usernamePassword });
      setUnSuccess('Kullanıcı adı değiştirildi. Yeniden giriş yapmanız gerekiyor...');
      setNewUsername(''); setUsernamePassword('');
      setTimeout(() => { localStorage.removeItem('admin_token'); window.location.href = '/admin/login'; }, 2000);
    } catch (err: unknown) {
      setUnError(apiError(err, 'Değiştirilemedi.'));
    } finally { setUnLoading(false); }
  };

  const handleChangeRole = async (adminId: number, currentRole: string) => {
    const newRole = currentRole === 'master' ? 'admin' : 'master';
    const label = newRole === 'master' ? 'Master Admin' : 'Admin';
    if (!confirm(`Rolü "${label}" olarak değiştirmek istediğinize emin misiniz?`)) return;
    try {
      await client.put(`/api/admin/users/${adminId}/role`, { role: newRole });
      loadAdmins();
    } catch (err: unknown) {
      alert(apiError(err, 'Rol değiştirilemedi.'));
    }
  };

  const handleCreateAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAdminMgmtMsg(''); setAdminMgmtErr('');
    setAdminMgmtLoading(true);
    try {
      await client.post('/api/admin/users', { username: newAdminUser.trim(), password: newAdminPass, email: newAdminEmail.trim() || null, role: newAdminRole });
      setNewAdminUser(''); setNewAdminPass(''); setNewAdminEmail(''); setNewAdminRole('admin');
      setAdminMgmtMsg('Admin oluşturuldu.');
      loadAdmins();
    } catch (err: unknown) {
      setAdminMgmtErr(apiError(err, 'Oluşturulamadı.'));
    } finally { setAdminMgmtLoading(false); }
  };

  const handleDeleteAdmin = async (id: number, username: string) => {
    if (!confirm(`"${username}" adminini silmek istediğinize emin misiniz?`)) return;
    try {
      await client.delete(`/api/admin/users/${id}`);
      loadAdmins();
    } catch (err: unknown) {
      alert(apiError(err, 'Silinemedi.'));
    }
  };

  const handleSaveOpenvpn = async (e: React.FormEvent) => {
    e.preventDefault();
    setOvpnSuccess(''); setOvpnError('');
    setOvpnSaving(true);
    try {
      // CA cert ve TLS-auth key write-only: boşsa payload'dan çıkar ki
      // backend mevcut değeri ezmesin (PUT boş string'i yazar).
      const payload: Record<string, string> = {
        vpn_dns_servers: vpnDns.trim(),
        vpn_routes: vpnRoutes.trim(),
        openvpn_endpoint: openvpnEndpoint.trim(),
        openvpn_port: openvpnPort.trim(),
        openvpn_proto: openvpnProto,
      };
      if (caCert.trim()) payload.openvpn_ca_cert = caCert.trim();
      if (tlsAuthKey.trim()) payload.openvpn_tls_auth_key = tlsAuthKey.trim();

      await client.put('/api/settings', payload);
      setOvpnSuccess('OpenVPN ayarları kaydedildi.');
      loadSettings(); // refresh has_ca_cert / has_tls_auth_key flags
    } catch (err: unknown) {
      setOvpnError(apiError(err, 'Kaydedilemedi.'));
    } finally {
      setOvpnSaving(false);
    }
  };

  const handleTotpSetup = async () => {
    setTotpLoading(true); setTotpErr(''); setTotpMsg('');
    try {
      const res = await client.get('/api/admin/totp/setup');
      setTotpSetupData(res.data);
      setTotpVerifyCode('');
    } catch (err: unknown) {
      setTotpErr(apiError(err, 'Hata oluştu'));
    } finally { setTotpLoading(false); }
  };

  const handleTotpEnable = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpSetupData) return;
    setTotpLoading(true); setTotpErr('');
    try {
      const res = await client.post('/api/admin/totp/enable', { secret: totpSetupData.secret, totp_code: totpVerifyCode });
      setTotpSetupData(null); setTotpVerifyCode('');
      setRecoveryCodes(res.data.recovery_codes || []);
    } catch (err: unknown) {
      setTotpErr(apiError(err, 'Kod doğrulanamadı'));
    } finally { setTotpLoading(false); }
  };

  const handleTotpDisable = async (e: React.FormEvent) => {
    e.preventDefault();
    setTotpLoading(true); setTotpErr('');
    try {
      await client.post('/api/admin/totp/disable', { totp_code: totpDisableCode });
      setTotpMsg('2FA devre dışı bırakıldı.');
      setShowDisable2fa(false); setTotpDisableCode('');
      window.location.reload();
    } catch (err: unknown) {
      setTotpErr(apiError(err, 'Kod doğrulanamadı'));
    } finally { setTotpLoading(false); }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwError(''); setPwSuccess('');
    if (newPassword !== confirmPassword) {
      setPwError('Yeni şifreler eşleşmiyor');
      return;
    }
    if (newPassword.length < 8) {
      setPwError('Yeni şifre en az 8 karakter olmalı');
      return;
    }
    setPwLoading(true);
    try {
      await client.post('/api/admin/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      });
      setPwSuccess('Şifre başarıyla değiştirildi');
      setCurrentPassword(''); setNewPassword(''); setConfirmPassword('');
    } catch (err: unknown) {
      setPwError(apiError(err, 'Şifre değiştirilemedi'));
    } finally {
      setPwLoading(false);
    }
  };

  const handleTestSmtp = async () => {
    if (!testRecipient.trim()) {
      setTestErrorMsg("Lütfen test alıcı e-posta adresi girin.");
      return;
    }

    setIsTesting(true);
    setTestSuccessMsg('');
    setTestErrorMsg('');

    try {
      const res = await client.post('/api/settings/test', {
        smtp_host: smtpHost.trim(),
        smtp_port: smtpPort.trim(),
        smtp_username: smtpUsername.trim(),
        smtp_password: smtpPassword, // Empty means it will fetch from DB
        smtp_sender: smtpSender.trim(),
        test_recipient: testRecipient.trim()
      });
      setTestSuccessMsg(res.data.message || "Test e-postası başarıyla gönderildi.");
    } catch (err: unknown) {
      setTestErrorMsg(apiError(err, "Test e-postası gönderilemedi. Bağlantı hatası."));
    } finally {
      setIsTesting(false);
    }
  };

  if (isLoading) {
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
          <h1>Sistem Ayarları</h1>
          <p>OpenVPN sunucu parametrelerini, SMTP davet e-postalarını ve portal erişim adresini düzenleyin.</p>
        </div>
      </div>

      {/* 3-column layout for master; single centered column for regular admins */}
      <div
        className={isMaster ? 'settings-grid settings-grid-master' : 'settings-grid'}
        style={isMaster ? undefined : { maxWidth: '520px', margin: '0 auto' }}
      >

        {/* ── LEFT: System config (master only) ── */}
        {isMaster && <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>

        {/* OpenVPN Configuration */}
        <div className="glass-card">
          <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
            <Shield size={20} className="text-accent" />
            OpenVPN Yapılandırması
          </h2>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.83rem', marginBottom: '1.5rem', lineHeight: '1.5' }}>
            İstemcilere üretilen <code>.ovpn</code> dosyalarında kullanılan sunucu adresi, ağ ve DNS ayarları ile CA sertifikası / TLS-Auth anahtarı. Erişim kontrolü nftables ACL kuralları ile yapılır — config yenilemeye gerek kalmaz.
          </p>

          {ovpnSuccess && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1.25rem', fontSize: '0.85rem' }}>
              <CheckCircle size={16} /> {ovpnSuccess}
            </div>
          )}
          {ovpnError && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1.25rem', fontSize: '0.85rem' }}>
              <AlertCircle size={16} /> {ovpnError}
            </div>
          )}

          <form onSubmit={handleSaveOpenvpn}>
            {/* Endpoint + Port + Proto */}
            <div className="form-group">
              <label className="form-label" htmlFor="ovpn-endpoint">Sunucu Adresi (Endpoint)</label>
              <input
                id="ovpn-endpoint"
                type="text"
                className="form-input"
                placeholder="Örn: vpn.sirketiniz.com"
                value={openvpnEndpoint}
                onChange={e => setOpenvpnEndpoint(e.target.value)}
              />
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', lineHeight: '1.3' }}>
                İstemcilerin bağlanacağı genel alan adı veya IP. .ovpn dosyasındaki <code>remote</code> satırına yazılır.
              </span>
            </div>

            <div style={{ display: 'flex', gap: '0.75rem' }}>
              <div className="form-group" style={{ flex: 1 }}>
                <label className="form-label" htmlFor="ovpn-port">Port</label>
                <input
                  id="ovpn-port"
                  type="text"
                  className="form-input"
                  placeholder="1194"
                  value={openvpnPort}
                  onChange={e => setOpenvpnPort(e.target.value)}
                />
              </div>
              <div className="form-group" style={{ flex: 1 }}>
                <label className="form-label" htmlFor="ovpn-proto">Protokol</label>
                <select
                  id="ovpn-proto"
                  className="form-input"
                  value={openvpnProto}
                  onChange={e => setOpenvpnProto(e.target.value)}
                >
                  <option value="udp">UDP</option>
                  <option value="tcp">TCP</option>
                </select>
              </div>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="vpn-dns">DNS Sunucuları</label>
              <input
                id="vpn-dns"
                type="text"
                className="form-input"
                placeholder="Örn: 10.20.30.11, 10.20.30.12"
                value={vpnDns}
                onChange={e => setVpnDns(e.target.value)}
              />
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', lineHeight: '1.3' }}>
                VPN bağlıyken istemciye push edilecek DNS sunucuları.
              </span>
            </div>

            <div className="form-group" style={{ marginBottom: '1.5rem' }}>
              <label className="form-label" htmlFor="vpn-routes">Split-Tunnel Route'ları</label>
              <input
                id="vpn-routes"
                type="text"
                className="form-input"
                placeholder="Örn: 10.0.0.0/8, 10.20.30.0/24"
                value={vpnRoutes}
                onChange={e => setVpnRoutes(e.target.value)}
              />
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', lineHeight: '1.3' }}>
                Virgülle ayrılmış CIDR listesi. VPN bağlıyken bu ağlara giden trafik tünele yönlendirilir. Erişim kontrolü grup ACL kuralları ile yapılır.
              </span>
            </div>

            {/* CA Certificate */}
            <div className="form-group" style={{ borderTop: '1px solid var(--border)', paddingTop: '1.25rem' }}>
              <label className="form-label" htmlFor="ovpn-ca" style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <FileKey size={14} /> CA Sertifikası (ca.crt)
                {hasCaCert && <span style={{ fontSize: '0.7rem', color: 'var(--success)', background: 'rgba(16,185,129,0.12)', border: '1px solid rgba(16,185,129,0.2)', padding: '0.1rem 0.4rem', borderRadius: '6px', display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}><CheckCircle size={10} /> Kayıtlı</span>}
              </label>
              <textarea
                id="ovpn-ca"
                className="form-input"
                style={{ fontFamily: 'monospace', fontSize: '0.72rem', minHeight: '110px', resize: 'vertical' }}
                placeholder={hasCaCert ? 'Kayıtlı — değiştirmek için yeni içeriği yapıştırın\n-----BEGIN CERTIFICATE-----' : '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
                value={caCert}
                onChange={e => setCaCert(e.target.value)}
              />
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', lineHeight: '1.3' }}>
                .ovpn dosyasındaki <code>&lt;ca&gt;</code> bloğuna gömülür. Boş bırakılırsa mevcut sertifika korunur.
              </span>
            </div>

            {/* TLS-Auth Key */}
            <div className="form-group" style={{ marginBottom: '1.5rem' }}>
              <label className="form-label" htmlFor="ovpn-tls" style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                <KeyRound size={14} /> TLS-Auth Anahtarı (ta.key)
                {hasTlsAuthKey && <span style={{ fontSize: '0.7rem', color: 'var(--success)', background: 'rgba(16,185,129,0.12)', border: '1px solid rgba(16,185,129,0.2)', padding: '0.1rem 0.4rem', borderRadius: '6px', display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}><CheckCircle size={10} /> Kayıtlı</span>}
              </label>
              <textarea
                id="ovpn-tls"
                className="form-input"
                style={{ fontFamily: 'monospace', fontSize: '0.72rem', minHeight: '90px', resize: 'vertical' }}
                placeholder={hasTlsAuthKey ? 'Kayıtlı — değiştirmek için yeni içeriği yapıştırın\n-----BEGIN OpenVPN Static key V1-----' : '-----BEGIN OpenVPN Static key V1-----\n...\n-----END OpenVPN Static key V1-----'}
                value={tlsAuthKey}
                onChange={e => setTlsAuthKey(e.target.value)}
              />
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', lineHeight: '1.3' }}>
                .ovpn dosyasındaki <code>&lt;tls-auth&gt;</code> bloğuna gömülür. Boş bırakılırsa mevcut anahtar korunur.
              </span>
            </div>

            <button type="submit" className="btn btn-accent" style={{ width: '100%' }} disabled={ovpnSaving}>
              {ovpnSaving ? <RefreshCw className="animate-spin" size={16} /> : <CheckCircle size={16} />}
              {ovpnSaving ? 'Kaydediliyor...' : 'OpenVPN Ayarlarını Kaydet'}
            </button>
          </form>
        </div>

        {/* SMTP Configuration */}
        <div className="glass-card">
          <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1.5rem' }}>
            <Mail size={20} className="text-accent" />
            SMTP & E-posta Bildirim Ayarları
          </h2>

          {successMsg && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1.25rem', fontSize: '0.85rem' }}>
              <CheckCircle size={16} />
              {successMsg}
            </div>
          )}

          {errorMsg && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1.25rem', fontSize: '0.85rem' }}>
              <AlertCircle size={16} />
              {errorMsg}
            </div>
          )}

          <form onSubmit={handleSave}>
            <div className="form-group">
              <label className="form-label" htmlFor="smtp-host">SMTP Sunucu Adresi (Host)</label>
              <input
                id="smtp-host"
                type="text"
                className="form-input"
                placeholder="Örn: smtp.gmail.com"
                value={smtpHost}
                onChange={(e) => setSmtpHost(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="smtp-port">SMTP Portu</label>
              <input
                id="smtp-port"
                type="text"
                className="form-input"
                placeholder="Örn: 587 veya 465"
                value={smtpPort}
                onChange={(e) => setSmtpPort(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="smtp-user">SMTP Kullanıcı Adı (Username)</label>
              <input
                id="smtp-user"
                type="text"
                className="form-input"
                placeholder="Örn: mail-gonderici@sirket.com"
                value={smtpUsername}
                onChange={(e) => setSmtpUsername(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="smtp-pass">SMTP Şifresi (Password)</label>
              <input
                id="smtp-pass"
                type="password"
                className="form-input"
                placeholder={hasPassword ? '••••••••' : 'Boş bırakılırsa mevcut şifre korunur'}
                value={smtpPassword}
                onChange={(e) => setSmtpPassword(e.target.value)}
                required={!hasPassword}
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="smtp-sender">Gönderici E-postası (From)</label>
              <input
                id="smtp-sender"
                type="email"
                className="form-input"
                placeholder="Örn: vpn-davet@sirket.com"
                value={smtpSender}
                onChange={(e) => setSmtpSender(e.target.value)}
                required
              />
            </div>

            <div className="form-group" style={{ borderTop: '1px solid var(--border)', paddingTop: '1.25rem', marginTop: '1.25rem' }}>
              <label className="form-label" htmlFor="portal-url">Kullanıcı Portalı URL Adresi</label>
              <input
                id="portal-url"
                type="url"
                className="form-input"
                placeholder="Örn: https://vpn.sirketiniz.com/portal"
                value={portalUrl}
                onChange={(e) => setPortalUrl(e.target.value)}
                required
              />
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', lineHeight: '1.3' }}>
                * Kullanıcıya gidecek davet e-postasında yer alacak olan portala giriş butonu bağlantısıdır.
              </span>
            </div>

            <button type="submit" className="btn btn-accent" style={{ width: '100%', marginTop: '1.5rem' }} disabled={isSaving}>
              {isSaving ? <RefreshCw className="animate-spin" size={16} /> : <CheckCircle size={16} />}
              {isSaving ? 'Ayarlar Kaydediliyor...' : 'Değişiklikleri Kaydet'}
            </button>
          </form>
        </div>

        {/* SMTP Test */}
        <div className="glass-card">
            <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem' }}>
              <Send size={18} className="text-warning" />
              SMTP Bağlantı Test Aracı
            </h2>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', lineHeight: '1.4', marginBottom: '1.25rem' }}>
              Yukarıda girdiğiniz SMTP ayarlarını doğrulamak için buraya bir test e-posta adresi yazıp anında doğrulama mesajı gönderebilirsiniz.
            </p>

            {testSuccessMsg && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1.25rem', fontSize: '0.85rem' }}>
                <CheckCircle size={16} />
                {testSuccessMsg}
              </div>
            )}

            {testErrorMsg && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1.25rem', fontSize: '0.85rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 600 }}>
                  <AlertCircle size={16} />
                  Bağlantı Hatası
                </div>
                <span style={{ fontSize: '0.78rem', wordBreak: 'break-all', marginTop: '0.25rem' }}>{testErrorMsg}</span>
              </div>
            )}

            <div className="form-group">
              <label className="form-label" htmlFor="test-recipient">Test Alıcı E-postası</label>
              <input
                id="test-recipient"
                type="email"
                className="form-input"
                placeholder="kendi-epostaniz@sirket.com"
                value={testRecipient}
                onChange={(e) => setTestRecipient(e.target.value)}
              />
            </div>

            <button
              type="button"
              className="btn btn-secondary"
              style={{ width: '100%', display: 'flex', gap: '0.5rem' }}
              onClick={handleTestSmtp}
              disabled={isTesting}
            >
              {isTesting ? <RefreshCw className="animate-spin" size={16} /> : <Send size={16} />}
              {isTesting ? 'Test E-postası Gönderiliyor...' : 'Test E-postası Gönder'}
            </button>
        </div>

        </div>} {/* end LEFT column */}

        {/* ── MIDDLE: Hesabım ── */}
        <div className="glass-card">
            <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
              <UserCog size={20} className="text-accent" />
              Hesabım
            </h2>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1.5rem' }}>
              Giriş yapan: <strong style={{ color: 'var(--text-secondary)' }}>{admin?.username}</strong>
              {isMaster && <span style={{ marginLeft: '0.5rem', fontSize: '0.72rem', color: 'var(--warning)' }}>👑 Master Admin</span>}
            </p>

            {/* Şifre sıfırlama e-postası */}
            <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '1.25rem', marginBottom: '1.25rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem', color: 'var(--text-secondary)' }}>
                <Mail size={14} /> Şifre Sıfırlama E-postası
              </div>
              <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: '0.6rem' }}>Bu adrese "Şifremi Unuttum" bağlantısı gönderilir.</p>
              {emailSuccess && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.5rem 0.75rem', borderRadius: '8px', marginBottom: '0.5rem', fontSize: '0.8rem' }}><CheckCircle size={13} /> {emailSuccess}</div>}
              {emailError && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.5rem 0.75rem', borderRadius: '8px', marginBottom: '0.5rem', fontSize: '0.8rem' }}><AlertCircle size={13} /> {emailError}</div>}
              <form onSubmit={handleSaveEmail} style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                <input className="form-input" type="email" placeholder="ornek@sirket.com" value={adminEmail} onChange={e => setAdminEmail(e.target.value)} />
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <input className="form-input" type="password" autoComplete="current-password" placeholder="Mevcut şifreniz" value={emailPassword} onChange={e => setEmailPassword(e.target.value)} style={{ flex: 1 }} />
                  <button type="submit" className="btn btn-secondary" disabled={emailLoading} style={{ flexShrink: 0 }}>
                    {emailLoading ? <RefreshCw size={13} className="animate-spin" /> : <CheckCircle size={13} />}
                  </button>
                </div>
              </form>
            </div>

            {/* Kullanıcı adı değiştir */}
            <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '1.25rem', marginBottom: '1.25rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.75rem', color: 'var(--text-secondary)' }}>
                <User size={14} /> Kullanıcı Adını Değiştir
              </div>
              {unSuccess && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.6rem', borderRadius: '8px', marginBottom: '0.75rem', fontSize: '0.82rem' }}><CheckCircle size={14} /> {unSuccess}</div>}
              {unError && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.6rem', borderRadius: '8px', marginBottom: '0.75rem', fontSize: '0.82rem' }}><AlertCircle size={14} /> {unError}</div>}
              <form onSubmit={handleChangeUsername} style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                <input className="form-input" type="text" placeholder="Yeni kullanıcı adı" value={newUsername} onChange={e => setNewUsername(e.target.value)} required minLength={3} />
                <input className="form-input" type="password" placeholder="Mevcut şifreniz" value={usernamePassword} onChange={e => setUsernamePassword(e.target.value)} required />
                <button type="submit" className="btn btn-secondary" disabled={unLoading}>
                  {unLoading ? <RefreshCw className="animate-spin" size={14} /> : <User size={14} />}
                  {unLoading ? 'Değiştiriliyor...' : 'Kullanıcı Adını Kaydet'}
                </button>
              </form>
            </div>

            {/* 2FA / TOTP */}
            <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: '1.25rem', marginBottom: '1.25rem' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.75rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                  <Smartphone size={14} /> İki Faktörlü Doğrulama (2FA)
                </div>
                {admin?.totp_enabled
                  ? <span style={{ fontSize: '0.72rem', color: 'var(--success)', background: 'rgba(16,185,129,0.12)', border: '1px solid rgba(16,185,129,0.2)', padding: '0.15rem 0.5rem', borderRadius: '6px', display: 'flex', alignItems: 'center', gap: '0.3rem' }}><ShieldCheck size={11} /> Etkin</span>
                  : <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)', background: 'rgba(255,255,255,0.05)', border: '1px solid var(--border)', padding: '0.15rem 0.5rem', borderRadius: '6px', display: 'flex', alignItems: 'center', gap: '0.3rem' }}><ShieldOff size={11} /> Devre Dışı</span>
                }
              </div>

              {totpMsg && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.5rem 0.75rem', borderRadius: '8px', marginBottom: '0.75rem', fontSize: '0.82rem' }}><CheckCircle size={13} /> {totpMsg}</div>}
              {totpErr && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.5rem 0.75rem', borderRadius: '8px', marginBottom: '0.75rem', fontSize: '0.82rem' }}><AlertCircle size={13} /> {totpErr}</div>}

              {/* 2FA disabled — setup flow */}
              {!admin?.totp_enabled && !totpSetupData && (
                <button className="btn btn-secondary" style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.4rem' }}
                  onClick={handleTotpSetup} disabled={totpLoading}>
                  {totpLoading ? <RefreshCw size={13} className="animate-spin" /> : <Shield size={13} />}
                  2FA Kur (Google Authenticator)
                </button>
              )}

              {!admin?.totp_enabled && totpSetupData && (
                <div>
                  <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '0.75rem' }}>
                    Google Authenticator ile QR kodu tarayın, ardından uygulama gösterilen 6 haneli kodu girin.
                  </p>
                  <div style={{ display: 'flex', justifyContent: 'center', background: 'white', borderRadius: '10px', padding: '1rem', marginBottom: '0.75rem' }}>
                    <QRCodeSVG value={totpSetupData.otpauth_uri} size={180} />
                  </div>
                  <div style={{ fontFamily: 'monospace', fontSize: '0.7rem', color: 'var(--text-muted)', wordBreak: 'break-all', background: 'rgba(0,0,0,0.2)', padding: '0.5rem', borderRadius: '6px', marginBottom: '0.75rem' }}>
                    Manuel giriş: {totpSetupData.secret}
                  </div>
                  <form onSubmit={handleTotpEnable} style={{ display: 'flex', gap: '0.5rem' }}>
                    <input
                      className="form-input"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      placeholder="6 haneli kod"
                      style={{ flex: 1, textAlign: 'center', letterSpacing: '0.3rem', fontFamily: 'monospace' }}
                      value={totpVerifyCode}
                      onChange={e => setTotpVerifyCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      required
                    />
                    <button type="submit" className="btn btn-primary" disabled={totpLoading || totpVerifyCode.length !== 6}>
                      {totpLoading ? <RefreshCw size={13} className="animate-spin" /> : <CheckCircle size={13} />}
                    </button>
                  </form>
                  <button className="btn btn-secondary" style={{ width: '100%', marginTop: '0.5rem', fontSize: '0.8rem' }}
                    onClick={() => { setTotpSetupData(null); setTotpErr(''); }}>İptal</button>
                </div>
              )}

              {/* 2FA enabled — disable flow */}
              {admin?.totp_enabled && !showDisable2fa && (
                <button className="btn btn-danger" style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.4rem', fontSize: '0.82rem' }}
                  onClick={() => { setShowDisable2fa(true); setTotpErr(''); }}>
                  <ShieldOff size={13} /> 2FA'yı Kaldır
                </button>
              )}

              {admin?.totp_enabled && showDisable2fa && (
                <form onSubmit={handleTotpDisable}>
                  <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: '0.5rem' }}>
                    Devre dışı bırakmak için uygulamadaki kodu onaylayın:
                  </p>
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <input
                      className="form-input"
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      placeholder="6 haneli kod"
                      style={{ flex: 1, textAlign: 'center', letterSpacing: '0.3rem', fontFamily: 'monospace' }}
                      value={totpDisableCode}
                      onChange={e => setTotpDisableCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      required
                      autoFocus
                    />
                    <button type="submit" className="btn btn-danger" disabled={totpLoading || totpDisableCode.length !== 6}>
                      {totpLoading ? <RefreshCw size={13} className="animate-spin" /> : 'Kaldır'}
                    </button>
                  </div>
                  <button type="button" className="btn btn-secondary" style={{ width: '100%', marginTop: '0.5rem', fontSize: '0.8rem' }}
                    onClick={() => { setShowDisable2fa(false); setTotpDisableCode(''); setTotpErr(''); }}>İptal</button>
                </form>
              )}
            </div>

            {/* Şifre değiştir */}
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.75rem', color: 'var(--text-secondary)' }}>
                <Lock size={14} /> Şifreyi Değiştir
              </div>
              {pwSuccess && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.6rem', borderRadius: '8px', marginBottom: '0.75rem', fontSize: '0.82rem' }}><CheckCircle size={14} /> {pwSuccess}</div>}
              {pwError && <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.6rem', borderRadius: '8px', marginBottom: '0.75rem', fontSize: '0.82rem' }}><AlertCircle size={14} /> {pwError}</div>}
              <form onSubmit={handleChangePassword} style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                <input className="form-input" type="password" placeholder="Mevcut şifre" value={currentPassword} onChange={e => setCurrentPassword(e.target.value)} required />
                <input className="form-input" type="password" placeholder="Yeni şifre (min 8 karakter)" value={newPassword} onChange={e => setNewPassword(e.target.value)} required />
                <input className="form-input" type="password" placeholder="Yeni şifre (tekrar)" value={confirmPassword} onChange={e => setConfirmPassword(e.target.value)} required />
                <button type="submit" className="btn btn-primary" disabled={pwLoading}>
                  {pwLoading ? <RefreshCw className="animate-spin" size={14} /> : <Lock size={14} />}
                  {pwLoading ? 'Değiştiriliyor...' : 'Şifreyi Kaydet'}
                </button>
              </form>
            </div>
        </div> {/* end MIDDLE Hesabım card */}

        {/* ── RIGHT: Admin management (master only) ── */}
        {isMaster && <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>

          {/* Admin Management */}
          <div className="glass-card">
              <h2 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1.5rem' }}>
                <UserCog size={20} className="text-accent" />
                Admin Yönetimi
              </h2>

              {adminMgmtMsg && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1rem', fontSize: '0.85rem' }}>
                  <CheckCircle size={16} /> {adminMgmtMsg}
                </div>
              )}
              {adminMgmtErr && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(239,68,68,0.12)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1rem', fontSize: '0.85rem' }}>
                  <AlertCircle size={16} /> {adminMgmtErr}
                </div>
              )}

              {/* Admin list */}
              <div style={{ marginBottom: '1.5rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                {admins.map((a, idx) => {
                  const isFirst = idx === 0; // lowest id = first
                  return (
                    <div key={a.id} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: 'rgba(255,255,255,0.04)', borderRadius: '8px', padding: '0.6rem 0.9rem' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                        {a.role === 'master'
                          ? <Crown size={14} style={{ color: 'var(--warning)' }} />
                          : <UserCog size={14} style={{ color: 'var(--text-muted)' }} />
                        }
                        <span style={{ fontWeight: 600, fontSize: '0.88rem' }}>{a.username}</span>
                        <span style={{ fontSize: '0.72rem', color: a.role === 'master' ? 'var(--warning)' : 'var(--text-muted)', background: 'rgba(255,255,255,0.06)', padding: '0.1rem 0.4rem', borderRadius: '4px' }}>
                          {a.role === 'master' ? 'Master' : 'Admin'}
                        </span>
                        {isFirst && <span style={{ fontSize: '0.68rem', color: 'var(--text-muted)', background: 'rgba(255,255,255,0.04)', padding: '0.1rem 0.4rem', borderRadius: '4px' }}>🔒 korumalı</span>}
                      </div>
                      <div style={{ display: 'flex', gap: '0.35rem' }}>
                        {a.totp_enabled && (
                          <button
                            className="btn btn-warning"
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                            title="2FA'yı sıfırla (telefon kaybı vb.)"
                            onClick={async () => {
                              if (!confirm(`"${a.username}" kullanıcısının 2FA'sını sıfırlamak istediğinize emin misiniz?`)) return;
                              try {
                                await client.delete(`/api/admin/users/${a.id}/totp`);
                                loadAdmins();
                              } catch (err: unknown) { alert(apiError(err, 'Sıfırlanamadı')); }
                            }}
                          >
                            2FA ↺
                          </button>
                        )}
                        {!isFirst && (
                          <button
                            className="btn btn-secondary"
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                            title={a.role === 'master' ? 'Admin\'e düşür' : 'Master yap'}
                            onClick={() => handleChangeRole(a.id, a.role)}
                          >
                            {a.role === 'master' ? '↓ Admin' : '↑ Master'}
                          </button>
                        )}
                        {!isFirst && (
                          <button className="btn btn-danger" style={{ padding: '0.2rem 0.4rem' }} onClick={() => handleDeleteAdmin(a.id, a.username)}>
                            <Trash2 size={13} />
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Create admin form */}
              <form onSubmit={handleCreateAdmin}>
                <div style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <UserPlus size={14} /> Yeni Admin Ekle
                </div>
                <div className="form-group">
                  <input className="form-input" type="text" placeholder="Kullanıcı adı" value={newAdminUser} onChange={e => setNewAdminUser(e.target.value)} required />
                </div>
                <div className="form-group">
                  <input className="form-input" type="email" placeholder="E-posta (şifre sıfırlama için)" value={newAdminEmail} onChange={e => setNewAdminEmail(e.target.value)} />
                </div>
                <div className="form-group">
                  <input className="form-input" type="password" placeholder="Şifre (min 8 karakter)" value={newAdminPass} onChange={e => setNewAdminPass(e.target.value)} required />
                </div>
                <div className="form-group" style={{ marginBottom: '1rem' }}>
                  <select className="form-input" value={newAdminRole} onChange={e => setNewAdminRole(e.target.value)}>
                    <option value="admin">Admin</option>
                    <option value="master">Master Admin</option>
                  </select>
                </div>
                <button type="submit" className="btn btn-primary" style={{ width: '100%' }} disabled={adminMgmtLoading}>
                  {adminMgmtLoading ? <RefreshCw className="animate-spin" size={15} /> : <UserPlus size={15} />}
                  {adminMgmtLoading ? 'Oluşturuluyor...' : 'Admin Oluştur'}
                </button>
              </form>
          </div>

          {/* Info card */}
          <div className="glass-card" style={{ background: 'rgba(0,0,0,0.15)' }}>
            <h3 style={{ fontFamily: 'var(--font-logo)', fontSize: '1rem', display: 'flex', alignItems: 'center', gap: '0.4rem', marginBottom: '0.75rem' }}>
              <SettingsIcon size={16} className="text-accent" />
              Kurumsal E-posta Akışı Nasıl Çalışır?
            </h3>
            <ul style={{ margin: 0, paddingLeft: '1.1rem', fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: '1.6' }}>
              <li style={{ marginBottom: '0.4rem' }}>Bir kullanıcı için yeni OpenVPN cihazı eklediğinizde sistem otomatik olarak ona davet e-postası atar.</li>
              <li style={{ marginBottom: '0.4rem' }}>E-postada kullanıcının portal geçiş kodu (Portal Passcode) bulunur.</li>
              <li style={{ marginBottom: '0.4rem' }}>Kullanıcı portal linkine basıp geçiş koduyla girer, <code>.ovpn</code> dosyasını indirir ve OpenVPN istemcisine aktarır.</li>
              <li>Bağlantıda kullanıcı adı olarak cihazın device_username değeri, şifre olarak portal geçiş kodu kullanılır.</li>
            </ul>
          </div>

        </div>} {/* end RIGHT column */}

      </div>

      {/* Recovery codes modal — shown once after 2FA enable */}
      {recoveryCodes && (
        <div className="modal-overlay">
          <div className="glass-card" style={{ width: '100%', maxWidth: '480px', padding: '2rem' }} onClick={e => e.stopPropagation()}>
            <h3 style={{ fontWeight: 700, marginBottom: '0.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <ShieldCheck size={18} style={{ color: 'var(--success)' }} /> 2FA Etkinleştirildi
            </h3>
            <div style={{ background: 'rgba(245,158,11,0.1)', border: '1px solid rgba(245,158,11,0.3)', borderRadius: '8px', padding: '0.75rem 1rem', margin: '1rem 0', fontSize: '0.82rem', color: '#f59e0b' }}>
              ⚠️ Aşağıdaki yedek kodları <strong>güvenli bir yere kaydedin</strong>. Her biri yalnızca bir kez kullanılabilir ve bir daha gösterilmez. Telefonunuzu kaybederseniz bu kodlarla giriş yapabilirsiniz.
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem', marginBottom: '1.25rem' }}>
              {recoveryCodes.map((code, i) => (
                <div key={i} style={{ fontFamily: 'monospace', fontSize: '1rem', fontWeight: 600, letterSpacing: '0.15rem', background: 'rgba(0,0,0,0.25)', borderRadius: '6px', padding: '0.5rem 0.75rem', textAlign: 'center', color: 'var(--text-primary)' }}>
                  {code}
                </div>
              ))}
            </div>
            <div style={{ display: 'flex', gap: '0.75rem' }}>
              <button className="btn btn-primary" style={{ flex: 1 }} onClick={() => {
                const txt = recoveryCodes.join('\n');
                const blob = new Blob([`${BRAND} 2FA Yedek Kodları\n\n${txt}\n\nHer kod yalnızca bir kez kullanılabilir.\n`], { type: 'text/plain' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url; a.download = `${BRAND_SLUG}-recovery-codes.txt`; a.click();
                URL.revokeObjectURL(url);
              }}>
                <Download size={14} style={{ marginRight: '0.3rem' }} /> Kodları İndir
              </button>
              <button className="btn btn-secondary" style={{ flex: 1 }} onClick={() => { setRecoveryCodes(null); window.location.reload(); }}>
                Kaydettim, Kapat
              </button>
            </div>
          </div>
        </div>
      )}
    </Layout>
  );
};

export default Settings;
