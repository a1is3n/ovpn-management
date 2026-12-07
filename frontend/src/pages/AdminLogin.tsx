import React, { useState, useRef, useEffect } from 'react';
import { useAuth } from '../contexts/AuthContext';
import { apiError } from '../api/client';
import { Shield, Key, User, Activity, AlertCircle, Smartphone, ArrowLeft } from 'lucide-react';
import { BRAND } from '../brand';

const AdminLogin: React.FC = () => {
  const { adminLogin, completeTotpLogin, cancelTotpChallenge, totpChallenge } = useAuth();

  // Step 1 — username + password
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Step 2 — TOTP
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [rememberDevice, setRememberDevice] = useState(false);
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpSubmitting, setTotpSubmitting] = useState(false);
  const totpInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (totpChallenge) {
      setTotpCode('');
      setRecoveryCode('');
      setUseRecovery(false);
      setTotpError(null);
      setTimeout(() => totpInputRef.current?.focus(), 50);
    }
  }, [totpChallenge]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsSubmitting(true);
    try {
      const needsTotp = await adminLogin(username.trim(), password);
      if (!needsTotp) window.location.href = '/admin';
    } catch (err: unknown) {
      setError(apiError(err, 'Giriş başarısız. Kullanıcı adı veya şifre hatalı.'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleTotpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    if (!useRecovery && totpCode.length !== 6) { setTotpError('6 haneli kodu eksiksiz girin'); return; }
    if (useRecovery && recoveryCode.trim().length < 8) { setTotpError('Geçerli bir yedek kod girin'); return; }
    setTotpSubmitting(true);
    try {
      if (useRecovery) {
        await completeTotpLogin(null, rememberDevice, recoveryCode.trim());
      } else {
        await completeTotpLogin(totpCode, rememberDevice);
      }
      window.location.href = '/admin';
    } catch (err: unknown) {
      setTotpError(apiError(err, 'Geçersiz kod'));
      setTotpCode('');
      setRecoveryCode('');
    } finally {
      setTotpSubmitting(false);
    }
  };

  const cardStyle: React.CSSProperties = {
    width: '100%',
    maxWidth: '420px',
    padding: '2.5rem 2rem',
    boxShadow: '0 20px 50px rgba(0, 0, 0, 0.5)',
    border: '1px solid rgba(255, 255, 255, 0.08)',
  };

  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', padding: '1.5rem' }}>
      <div className="glass-card" style={cardStyle}>

        {/* Header */}
        <div style={{ textAlign: 'center', marginBottom: '2rem' }}>
          <div style={{
            width: '56px', height: '56px',
            background: 'linear-gradient(135deg, hsl(248, 85%, 60%) 0%, hsl(265, 80%, 55%) 100%)',
            borderRadius: '12px', display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
            color: 'var(--text-primary)', boxShadow: 'var(--shadow-primary)', marginBottom: '1rem',
          }}>
            {totpChallenge ? <Smartphone size={28} className="stroke-[2]" /> : <Shield size={28} className="stroke-[2]" />}
          </div>
          <h1 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.75rem', fontWeight: 700, marginBottom: '0.25rem' }}>
            {BRAND} Admin
          </h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
            {totpChallenge ? 'İki Faktörlü Doğrulama' : 'OpenVPN Ağ Kontrol ve Güvenlik Yönetim Paneli'}
          </p>
        </div>

        {/* ── Step 1: username + password ── */}
        {!totpChallenge && (
          <>
            {error && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', background: 'var(--danger-glow)', color: 'var(--danger)', border: '1px solid hsla(346, 84%, 55%, 0.2)', padding: '0.75rem 1rem', borderRadius: '10px', fontSize: '0.85rem', lineHeight: '1.4', marginBottom: '1.5rem' }}>
                <AlertCircle size={18} style={{ flexShrink: 0 }} />
                <span>{error}</span>
              </div>
            )}
            <form onSubmit={handleSubmit}>
              <div className="form-group">
                <label className="form-label" htmlFor="username">Yönetici Kullanıcı Adı</label>
                <div style={{ position: 'relative' }}>
                  <User size={18} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                  <input id="username" type="text" className="form-input" style={{ paddingLeft: '2.5rem' }}
                    placeholder="admin" value={username} onChange={e => setUsername(e.target.value)} required disabled={isSubmitting} />
                </div>
              </div>
              <div className="form-group" style={{ marginBottom: '2rem' }}>
                <label className="form-label" htmlFor="password">Şifre</label>
                <div style={{ position: 'relative' }}>
                  <Key size={18} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                  <input id="password" type="password" className="form-input" style={{ paddingLeft: '2.5rem' }}
                    placeholder="••••••••" value={password} onChange={e => setPassword(e.target.value)} required disabled={isSubmitting} />
                </div>
              </div>
              <button type="submit" className="btn btn-primary" style={{ width: '100%', padding: '0.9rem' }} disabled={isSubmitting}>
                {isSubmitting ? <Activity className="animate-spin" size={18} /> : 'Sisteme Güvenli Giriş Yap'}
              </button>
            </form>
            <div style={{ textAlign: 'center', marginTop: '1.5rem', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between' }}>
              <a href="/admin/forgot-password" style={{ color: 'var(--text-muted)', textDecoration: 'none' }}
                onMouseEnter={e => e.currentTarget.style.color = 'var(--accent)'}
                onMouseLeave={e => e.currentTarget.style.color = 'var(--text-muted)'}>
                Şifremi Unuttum
              </a>
              <a href="/portal/login" style={{ color: 'var(--text-muted)', textDecoration: 'none' }}
                onMouseEnter={e => e.currentTarget.style.color = 'var(--accent)'}
                onMouseLeave={e => e.currentTarget.style.color = 'var(--text-muted)'}>
                Kullanıcı Portalı →
              </a>
            </div>
          </>
        )}

        {/* ── Step 2: TOTP ── */}
        {totpChallenge && (
          <>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', textAlign: 'center', marginBottom: '1.75rem', lineHeight: '1.5' }}>
              Google Authenticator uygulamasındaki <strong>6 haneli kodu</strong> girin.
            </p>

            {totpError && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', background: 'var(--danger-glow)', color: 'var(--danger)', border: '1px solid hsla(346, 84%, 55%, 0.2)', padding: '0.75rem 1rem', borderRadius: '10px', fontSize: '0.85rem', marginBottom: '1.5rem' }}>
                <AlertCircle size={18} style={{ flexShrink: 0 }} />
                <span>{totpError}</span>
              </div>
            )}

            <form onSubmit={handleTotpSubmit}>
              <div className="form-group" style={{ marginBottom: '1.25rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.4rem' }}>
                  <label className="form-label" style={{ margin: 0 }}>
                    {useRecovery ? 'Yedek Kod' : 'Doğrulama Kodu'}
                  </label>
                  <button
                    type="button"
                    style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--accent)', fontSize: '0.75rem', textDecoration: 'underline', padding: 0 }}
                    onClick={() => { setUseRecovery(!useRecovery); setTotpCode(''); setRecoveryCode(''); setTotpError(null); }}
                  >
                    {useRecovery ? '← Authenticator kodunu kullan' : 'Yedek kod kullan'}
                  </button>
                </div>
                {!useRecovery ? (
                  <input
                    ref={totpInputRef}
                    id="totp-code"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    className="form-input"
                    style={{ textAlign: 'center', fontSize: '1.6rem', letterSpacing: '0.5rem', fontFamily: 'monospace', padding: '0.75rem' }}
                    placeholder="000000"
                    maxLength={6}
                    value={totpCode}
                    onChange={e => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    disabled={totpSubmitting}
                  />
                ) : (
                  <input
                    ref={totpInputRef}
                    type="text"
                    className="form-input"
                    style={{ textAlign: 'center', fontSize: '1.1rem', letterSpacing: '0.15rem', fontFamily: 'monospace', padding: '0.75rem' }}
                    placeholder="XXXX-XXXX"
                    value={recoveryCode}
                    onChange={e => setRecoveryCode(e.target.value.toUpperCase())}
                    disabled={totpSubmitting}
                    autoFocus
                  />
                )}
              </div>

              <label style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '0.84rem', color: 'var(--text-secondary)', marginBottom: '1.5rem', cursor: 'pointer', userSelect: 'none' }}>
                <input
                  type="checkbox"
                  checked={rememberDevice}
                  onChange={e => setRememberDevice(e.target.checked)}
                  style={{ width: '16px', height: '16px', accentColor: 'var(--accent)', cursor: 'pointer' }}
                />
                Bu tarayıcıyı 30 gün hatırla (bir daha sorma)
              </label>

              <button type="submit" className="btn btn-primary" style={{ width: '100%', padding: '0.9rem', marginBottom: '0.75rem' }}
                disabled={totpSubmitting || (!useRecovery && totpCode.length !== 6) || (useRecovery && recoveryCode.trim().length < 8)}>
                {totpSubmitting ? <Activity className="animate-spin" size={18} /> : 'Doğrula ve Giriş Yap'}
              </button>

              <button type="button" className="btn btn-secondary" style={{ width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.4rem' }}
                onClick={cancelTotpChallenge}>
                <ArrowLeft size={15} /> Geri Dön
              </button>
            </form>
          </>
        )}
      </div>
    </div>
  );
};

export default AdminLogin;
