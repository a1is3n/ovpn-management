import React, { useState } from 'react';
import axios from 'axios';
import { Shield, AlertCircle, CheckCircle, RefreshCw, Key } from 'lucide-react';
import { apiError } from '../api/client';

// Landing page of the emailed "yeni geçiş kodu" link. The link itself changes
// nothing: rotation happens only on the button's POST, so mail scanners that
// pre-fetch links can't rotate the passcode (which is also the VPN password).
const PortalResetPasscode: React.FC = () => {
  const token = new URLSearchParams(window.location.search).get('token') || '';
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<{ email: string; passcode: string; emailed?: boolean } | null>(null);

  const handleConfirm = async () => {
    setLoading(true); setError('');
    try {
      const res = await axios.post('/api/portal/confirm-passcode-reset', { token });
      setResult({ email: res.data.email, passcode: res.data.passcode, emailed: res.data.emailed });
    } catch (err: unknown) {
      setError(apiError(err, 'Geçiş kodu yenilenemedi.'));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', padding: '1.5rem' }}>
      <div className="glass-card" style={{ width: '100%', maxWidth: '440px', padding: '2.5rem 2rem' }}>
        <div style={{ textAlign: 'center', marginBottom: '1.75rem' }}>
          <div style={{ width: '56px', height: '56px', background: 'linear-gradient(135deg,hsl(248,85%,60%),hsl(265,80%,55%))', borderRadius: '12px', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', marginBottom: '1rem' }}>
            <Shield size={28} />
          </div>
          <h1 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.5rem', fontWeight: 700, marginBottom: '0.25rem' }}>Yeni Geçiş Kodu</h1>
        </div>

        {!token ? (
          <div style={{ textAlign: 'center' }}>
            <AlertCircle size={28} style={{ color: 'var(--danger)', marginBottom: '0.75rem' }} />
            <p style={{ color: 'var(--danger)', marginBottom: '1rem' }}>Geçersiz bağlantı. Lütfen e-postanızdaki bağlantıyı kullanın.</p>
            <a href="/portal/login" style={{ color: 'var(--accent)', fontSize: '0.85rem' }}>Giriş sayfasına dön</a>
          </div>
        ) : result ? (
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '0.85rem 1rem', borderRadius: '10px', marginBottom: '1.25rem', fontSize: '0.86rem' }}>
              <CheckCircle size={18} style={{ flexShrink: 0 }} /> Geçiş kodunuz yenilendi.
            </div>
            <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>
              <strong>{result.email}</strong> için yeni geçiş kodu:
            </p>
            <div style={{ fontFamily: 'monospace', fontSize: '1.2rem', fontWeight: 700, letterSpacing: '0.08rem', background: 'rgba(0,0,0,0.25)', borderRadius: '8px', padding: '0.85rem', textAlign: 'center', marginBottom: '1rem', wordBreak: 'break-all', userSelect: 'all' }}>
              {result.passcode}
            </div>
            <div style={{ background: 'rgba(245,158,11,0.1)', border: '1px solid rgba(245,158,11,0.3)', borderRadius: '8px', padding: '0.75rem 1rem', marginBottom: '1.25rem', fontSize: '0.8rem', color: '#f59e0b' }}>
              ⚠️ Bu kod bu sayfada bir daha gösterilmez. Aynı kod VPN şifrenizdir: VPN uygulamanızda kayıtlı eski şifreyi bununla değiştirin.
            </div>
            <p style={{ fontSize: '0.8rem', color: result.emailed ? 'var(--success)' : 'var(--danger)', marginBottom: '1.25rem' }}>
              {result.emailed
                ? '✓ Yeni geçiş kodu e-posta adresinize de gönderildi.'
                : '⚠ E-posta gönderilemedi — kodu şimdi kaydedin.'}
            </p>
            <a href="/portal/login">
              <button className="btn btn-primary" style={{ width: '100%' }}>Portala Giriş Yap</button>
            </a>
          </div>
        ) : (
          <>
            {error && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'var(--danger-glow)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1.25rem', fontSize: '0.85rem' }}>
                <AlertCircle size={16} style={{ flexShrink: 0 }} /> {error}
              </div>
            )}
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.6, marginBottom: '1.5rem' }}>
              Onayladığınızda eski geçiş kodunuz geçersiz olur ve yeni kod bu sayfada gösterilir.
              VPN bağlantınız da yeni kodu ister — VPN uygulamanızdaki şifreyi güncellemeniz gerekir.
            </p>
            <button className="btn btn-primary" style={{ width: '100%', padding: '0.9rem', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem' }}
              onClick={handleConfirm} disabled={loading}>
              {loading ? <RefreshCw size={16} className="animate-spin" /> : <Key size={16} />}
              Yeni Geçiş Kodu Oluştur
            </button>
            <div style={{ textAlign: 'center', marginTop: '1rem' }}>
              <a href="/portal/login" style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>Vazgeç — mevcut kodumu kullanacağım</a>
            </div>
          </>
        )}
      </div>
    </div>
  );
};

export default PortalResetPasscode;
