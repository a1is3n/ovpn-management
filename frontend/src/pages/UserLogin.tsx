import React, { useState } from 'react';
import axios from 'axios';
import { useAuth } from '../contexts/AuthContext';
import { apiError } from '../api/client';
import { Shield, Key, User, Activity, AlertCircle, Mail, CheckCircle } from 'lucide-react';
import { BRAND } from '../brand';

const UserLogin: React.FC = () => {
  const { userLogin } = useAuth();
  const [email, setEmail] = useState<string>('');
  const [passcode, setPasscode] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [resendState, setResendState] = useState<'idle' | 'sending' | 'sent'>('idle');

  const handleResendPasscode = async () => {
    if (!email.trim()) {
      setError('Geçiş kodu göndermek için önce e-posta adresinizi girin.');
      return;
    }
    setError(null);
    setResendState('sending');
    try {
      await axios.post('/api/portal/resend-passcode', { email: email.trim() });
    } catch {
      // always show success to prevent enumeration
    } finally {
      setResendState('sent');
      setTimeout(() => setResendState('idle'), 6000);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsSubmitting(true);
    try {
      await userLogin(email.trim(), passcode.trim());
      window.location.href = '/portal';
    } catch (err: unknown) {
      setError(apiError(err, "Giriş başarısız. E-posta veya geçiş kodunu kontrol edin."));
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div style={{
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      minHeight: '100vh',
      padding: '1.5rem',
      position: 'relative'
    }}>
      <div className="glass-card" style={{
        width: '100%',
        maxWidth: '420px',
        padding: '2.5rem 2rem',
        boxShadow: '0 20px 50px rgba(0, 0, 0, 0.5)',
        border: '1px solid rgba(255, 255, 255, 0.08)'
      }}>
        <div style={{ textAlign: 'center', marginBottom: '2rem' }}>
          <div style={{
            width: '56px',
            height: '56px',
            background: 'linear-gradient(135deg, var(--primary) 0%, var(--accent) 100%)',
            borderRadius: '12px',
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'var(--text-primary)',
            boxShadow: 'var(--shadow-primary)',
            marginBottom: '1rem'
          }}>
            <Shield size={28} className="stroke-[2]" />
          </div>
          <h1 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.75rem', fontWeight: 700, marginBottom: '0.25rem' }}>
            {BRAND} Portal
          </h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
            Bireysel VPN cihaz konfigürasyon arayüzü
          </p>
        </div>

        {error && (
          <div style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.65rem',
            background: 'var(--danger-glow)',
            color: 'var(--danger)',
            border: '1px solid hsla(346, 84%, 55%, 0.2)',
            padding: '0.75rem 1rem',
            borderRadius: '10px',
            fontSize: '0.85rem',
            lineHeight: '1.4',
            marginBottom: '1.5rem'
          }}>
            <AlertCircle size={18} style={{ flexShrink: 0 }} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label" htmlFor="email">E-posta Adresi</label>
            <div style={{ position: 'relative' }}>
              <User size={18} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
              <input
                id="email"
                type="email"
                className="form-input"
                style={{ paddingLeft: '2.5rem' }}
                placeholder="kullanici@sirket.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                disabled={isSubmitting}
              />
            </div>
          </div>

          <div className="form-group" style={{ marginBottom: '2rem' }}>
            <label className="form-label" htmlFor="passcode">Geçiş Kodu</label>
            <div style={{ position: 'relative' }}>
              <Key size={18} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
              <input
                id="passcode"
                type="password"
                className="form-input"
                style={{ paddingLeft: '2.5rem', fontFamily: 'monospace' }}
                placeholder="E-posta ile gönderilen geçiş kodunuz..."
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                required
                disabled={isSubmitting}
              />
            </div>
          </div>

          <button
            type="submit"
            className="btn btn-accent"
            style={{ width: '100%', padding: '0.9rem' }}
            disabled={isSubmitting}
          >
            {isSubmitting ? (
              <Activity className="animate-spin" size={18} />
            ) : (
              "Portala Güvenli Giriş Yap"
            )}
          </button>
        </form>

        {resendState === 'sent' && (
          <div style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.6rem',
            background: 'rgba(6, 182, 212, 0.08)',
            color: 'var(--accent)',
            border: '1px solid rgba(6, 182, 212, 0.2)',
            padding: '0.65rem 1rem',
            borderRadius: '10px',
            fontSize: '0.83rem',
            marginTop: '1rem',
          }}>
            <CheckCircle size={16} style={{ flexShrink: 0 }} />
            E-posta adresiniz kayıtlıysa yenileme bağlantısı gönderildi. Bağlantıyı açıp onaylayana kadar mevcut kodunuz geçerli kalır.
          </div>
        )}

        <div style={{ textAlign: 'center', marginTop: '1.25rem', fontSize: '0.82rem' }}>
          <button
            type="button"
            onClick={handleResendPasscode}
            disabled={resendState === 'sending'}
            style={{
              background: 'none',
              border: 'none',
              cursor: resendState === 'sending' ? 'default' : 'pointer',
              color: 'var(--text-muted)',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.4rem',
              padding: 0,
              fontSize: '0.82rem',
              transition: 'color 0.2s',
            }}
            onMouseEnter={(e) => { if (resendState !== 'sending') e.currentTarget.style.color = 'var(--accent)'; }}
            onMouseLeave={(e) => { e.currentTarget.style.color = 'var(--text-muted)'; }}
          >
            {resendState === 'sending'
              ? <><Activity className="animate-spin" size={14} /> Gönderiliyor...</>
              : <><Mail size={14} /> Geçiş kodumu yenile (e-posta ile)</>
            }
          </button>
        </div>

        <div style={{ textAlign: 'center', marginTop: '0.75rem', fontSize: '0.8rem' }}>
          <a href="/admin/login" style={{ color: 'var(--text-muted)', textDecoration: 'none', transition: '0.2s' }} onMouseEnter={(e) => e.currentTarget.style.color = 'var(--accent)'} onMouseLeave={(e) => e.currentTarget.style.color = 'var(--text-muted)'}>
            Yönetici Giriş Paneli
          </a>
        </div>
      </div>
    </div>
  );
};

export default UserLogin;
