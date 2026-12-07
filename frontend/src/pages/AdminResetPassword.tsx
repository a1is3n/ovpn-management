import React, { useState } from 'react';
import { Shield, Lock, AlertCircle, CheckCircle, RefreshCw } from 'lucide-react';
import client, { apiError } from '../api/client';

const AdminResetPassword: React.FC = () => {
  const token = new URLSearchParams(window.location.search).get('token') || '';
  const [newPassword, setNewPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [loading, setLoading] = useState(false);
  const [success, setSuccess] = useState('');
  const [error, setError] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(''); setSuccess('');
    if (newPassword !== confirm) { setError('Şifreler eşleşmiyor.'); return; }
    setLoading(true);
    try {
      const res = await client.post('/api/admin/reset-password', { token, new_password: newPassword });
      setSuccess(res.data.message);
    } catch (err: unknown) {
      setError(apiError(err, 'Bir hata oluştu.'));
    } finally {
      setLoading(false);
    }
  };

  if (!token) {
    return (
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh' }}>
        <div className="glass-card" style={{ padding: '2rem', maxWidth: '420px', width: '100%', textAlign: 'center' }}>
          <AlertCircle size={32} style={{ color: 'var(--danger)', marginBottom: '1rem' }} />
          <p style={{ color: 'var(--danger)' }}>Geçersiz bağlantı. Lütfen e-postanızdaki bağlantıyı kullanın.</p>
          <a href="/admin/login" style={{ color: 'var(--accent)', fontSize: '0.85rem' }}>Giriş sayfasına dön</a>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', padding: '1.5rem' }}>
      <div className="glass-card" style={{ width: '100%', maxWidth: '420px', padding: '2.5rem 2rem' }}>
        <div style={{ textAlign: 'center', marginBottom: '2rem' }}>
          <div style={{ width: '56px', height: '56px', background: 'linear-gradient(135deg,hsl(248,85%,60%),hsl(265,80%,55%))', borderRadius: '12px', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', marginBottom: '1rem' }}>
            <Shield size={28} />
          </div>
          <h1 style={{ fontFamily: 'var(--font-logo)', fontSize: '1.5rem', fontWeight: 700, marginBottom: '0.25rem' }}>Yeni Şifre Belirle</h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>En az 8 karakter içeren yeni şifrenizi girin.</p>
        </div>

        {success ? (
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: 'var(--success)', border: '1px solid hsla(142,76%,45%,0.2)', padding: '1rem', borderRadius: '10px', marginBottom: '1.5rem', fontSize: '0.88rem' }}>
              <CheckCircle size={18} style={{ flexShrink: 0 }} /> {success}
            </div>
            <a href="/admin/login">
              <button className="btn btn-primary" style={{ width: '100%' }}>Giriş Sayfasına Git</button>
            </a>
          </div>
        ) : (
          <>
            {error && (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', background: 'var(--danger-glow)', color: 'var(--danger)', border: '1px solid hsla(346,84%,55%,0.2)', padding: '0.75rem', borderRadius: '10px', marginBottom: '1.5rem', fontSize: '0.85rem' }}>
                <AlertCircle size={16} /> {error}
              </div>
            )}
            <form onSubmit={handleSubmit}>
              <div className="form-group">
                <label className="form-label">Yeni Şifre</label>
                <div style={{ position: 'relative' }}>
                  <Lock size={18} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                  <input className="form-input" style={{ paddingLeft: '2.5rem' }} type="password" placeholder="En az 8 karakter" value={newPassword} onChange={e => setNewPassword(e.target.value)} required minLength={8} />
                </div>
              </div>
              <div className="form-group" style={{ marginBottom: '1.5rem' }}>
                <label className="form-label">Şifre (Tekrar)</label>
                <div style={{ position: 'relative' }}>
                  <Lock size={18} style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
                  <input className="form-input" style={{ paddingLeft: '2.5rem' }} type="password" placeholder="••••••••" value={confirm} onChange={e => setConfirm(e.target.value)} required />
                </div>
              </div>
              <button type="submit" className="btn btn-primary" style={{ width: '100%', padding: '0.9rem' }} disabled={loading}>
                {loading ? <RefreshCw className="animate-spin" size={18} /> : 'Şifreyi Kaydet'}
              </button>
            </form>
          </>
        )}
      </div>
    </div>
  );
};

export default AdminResetPassword;
