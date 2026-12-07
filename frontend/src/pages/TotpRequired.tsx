import React, { useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { useAuth } from '../contexts/AuthContext';
import client, { apiError } from '../api/client';
import { Shield, Smartphone, CheckCircle, AlertCircle, RefreshCw, LogOut, Download } from 'lucide-react';
import { BRAND, BRAND_SLUG } from '../brand';

const TotpRequired: React.FC = () => {
  const { admin, adminLogout } = useAuth();

  const [setupData, setSetupData] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [verifyCode, setVerifyCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  // Returned exactly once by /totp/enable. Reloading straight away (as this page
  // used to) threw them away — and every admin without 2FA enrols here, so none
  // of them ever saw a code. Hold the reload until they confirm they saved them.
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  const handleSetup = async () => {
    setLoading(true); setError('');
    try {
      const res = await client.get('/api/admin/totp/setup');
      setSetupData(res.data);
    } catch (err: unknown) {
      setError(apiError(err, 'Hata oluştu'));
    } finally { setLoading(false); }
  };

  const handleEnable = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!setupData) return;
    setLoading(true); setError('');
    try {
      const res = await client.post('/api/admin/totp/enable', {
        secret: setupData.secret,
        totp_code: verifyCode,
      });
      const codes: string[] = res.data?.recovery_codes || [];
      if (codes.length) setRecoveryCodes(codes);
      else window.location.reload();
    } catch (err: unknown) {
      setError(apiError(err, 'Kod doğrulanamadı'));
      setVerifyCode('');
    } finally { setLoading(false); }
  };

  const downloadCodes = () => {
    if (!recoveryCodes) return;
    const blob = new Blob([`${BRAND} 2FA Yedek Kodları\n\n${recoveryCodes.join('\n')}\n\nHer kod yalnızca bir kez kullanılabilir.\n`], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `${BRAND_SLUG}-recovery-codes.txt`; a.click();
    URL.revokeObjectURL(url);
  };

  if (recoveryCodes) {
    return (
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', padding: '1.5rem' }}>
        <div className="glass-card" style={{ width: '100%', maxWidth: '480px', padding: '2rem' }}>
          <h3 style={{ fontWeight: 700, marginBottom: '0.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <CheckCircle size={18} style={{ color: 'var(--success)' }} /> 2FA Etkinleştirildi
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
          <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
            <button className="btn btn-primary" style={{ flex: 1 }} onClick={downloadCodes}>
              <Download size={14} style={{ marginRight: '0.3rem' }} /> Kodları İndir
            </button>
            <button className="btn btn-secondary" style={{ flex: 1 }} onClick={() => window.location.reload()}>
              Kaydettim, Devam Et
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', padding: '1.5rem' }}>
      <div className="glass-card" style={{ width: '100%', maxWidth: '460px', padding: '2.5rem 2rem', boxShadow: '0 20px 50px rgba(0,0,0,0.5)', border: '1px solid rgba(255,255,255,0.08)' }}>

        {/* Header */}
        <div style={{ textAlign: 'center', marginBottom: '2rem' }}>
          <div style={{
            width: '56px', height: '56px',
            background: 'linear-gradient(135deg, hsl(248,85%,60%) 0%, hsl(265,80%,55%) 100%)',
            borderRadius: '12px', display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
            color: 'var(--text-primary)', boxShadow: 'var(--shadow-primary)', marginBottom: '1rem',
          }}>
            <Smartphone size={28} />
          </div>
          <h1 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.5rem', fontWeight: 700, marginBottom: '0.4rem' }}>
            2FA Kurulumu Gerekli
          </h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', lineHeight: '1.5' }}>
            Merhaba <strong>{admin?.username}</strong>, bu panele erişmek için<br />
            iki faktörlü doğrulamayı etkinleştirmeniz zorunludur.
          </p>
        </div>

        {error && (
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', background: 'var(--danger-glow)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '10px', fontSize: '0.85rem', marginBottom: '1.25rem' }}>
            <AlertCircle size={16} style={{ flexShrink: 0 }} /> {error}
          </div>
        )}

        {/* Step 1: Start setup */}
        {!setupData && (
          <div>
            <div style={{ background: 'rgba(6,182,212,0.07)', border: '1px solid rgba(6,182,212,0.2)', borderRadius: '10px', padding: '1rem', marginBottom: '1.5rem', fontSize: '0.83rem', color: 'var(--text-secondary)', lineHeight: '1.6' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontWeight: 600, color: 'var(--accent)', marginBottom: '0.5rem' }}>
                <Shield size={14} /> Nasıl kurulur?
              </div>
              <ol style={{ margin: 0, paddingLeft: '1.1rem' }}>
                <li>Telefonunuza <strong>Google Authenticator</strong> veya <strong>Authy</strong> kurun</li>
                <li>"QR Oluştur" butonuna basın</li>
                <li>Uygulamada "+" → "QR Kodu Tara" ile tarayın</li>
                <li>Uygulama gösterilen 6 haneli kodu girin</li>
              </ol>
            </div>
            <button className="btn btn-primary" style={{ width: '100%', padding: '0.9rem', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem' }}
              onClick={handleSetup} disabled={loading}>
              {loading ? <RefreshCw size={16} className="animate-spin" /> : <Smartphone size={16} />}
              QR Kodu Oluştur
            </button>
          </div>
        )}

        {/* Step 2: QR + verify */}
        {setupData && (
          <div>
            <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '1rem', textAlign: 'center' }}>
              Uygulamanız ile aşağıdaki QR kodu tarayın:
            </p>
            <div style={{ display: 'flex', justifyContent: 'center', background: 'white', borderRadius: '12px', padding: '1.25rem', marginBottom: '1rem' }}>
              <QRCodeSVG value={setupData.otpauth_uri} size={200} />
            </div>
            <div style={{ fontFamily: 'monospace', fontSize: '0.68rem', color: 'var(--text-muted)', wordBreak: 'break-all', background: 'rgba(0,0,0,0.2)', padding: '0.5rem 0.75rem', borderRadius: '6px', marginBottom: '1.25rem' }}>
              Manuel giriş: {setupData.secret}
            </div>

            <form onSubmit={handleEnable}>
              <div className="form-group" style={{ marginBottom: '1.25rem' }}>
                <label className="form-label">Uygulamadaki 6 haneli kodu girin</label>
                <input
                  className="form-input"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  placeholder="000000"
                  style={{ textAlign: 'center', fontSize: '1.5rem', letterSpacing: '0.5rem', fontFamily: 'monospace', padding: '0.75rem' }}
                  value={verifyCode}
                  onChange={e => setVerifyCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  autoFocus
                  required
                />
              </div>
              <button type="submit" className="btn btn-primary" style={{ width: '100%', padding: '0.9rem', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem' }}
                disabled={loading || verifyCode.length !== 6}>
                {loading ? <RefreshCw size={16} className="animate-spin" /> : <CheckCircle size={16} />}
                Doğrula ve 2FA'yı Etkinleştir
              </button>
            </form>
          </div>
        )}

        <button
          className="btn btn-secondary"
          style={{ width: '100%', marginTop: '1rem', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.4rem', fontSize: '0.82rem' }}
          onClick={() => { adminLogout(); window.location.href = '/admin/login'; }}
        >
          <LogOut size={14} /> Çıkış Yap
        </button>
      </div>
    </div>
  );
};

export default TotpRequired;
