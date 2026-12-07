import React from 'react';

interface BadgeProps {
  children: React.ReactNode;
  variant?: 'primary' | 'accent' | 'success' | 'danger' | 'warning';
}

const Badge: React.FC<BadgeProps> = ({ children, variant = 'primary' }) => {
  const styles = {
    display: 'inline-block',
    padding: '0.25rem 0.65rem',
    borderRadius: '6px',
    fontSize: '0.75rem',
    fontWeight: 600,
    textTransform: 'uppercase' as const,
    letterSpacing: '0.5px',
    transition: 'all 0.2s ease',
  };

  const getColors = () => {
    switch (variant) {
      case 'accent':
        return {
          background: 'var(--accent-glow)',
          color: 'var(--accent)',
          border: '1px solid hsla(186, 100%, 48%, 0.15)',
        };
      case 'success':
        return {
          background: 'var(--success-glow)',
          color: 'var(--success)',
          border: '1px solid hsla(142, 76%, 45%, 0.15)',
        };
      case 'danger':
        return {
          background: 'var(--danger-glow)',
          color: 'var(--danger)',
          border: '1px solid hsla(346, 84%, 55%, 0.15)',
        };
      case 'warning':
        return {
          background: 'rgba(245, 158, 11, 0.12)',
          color: 'var(--warning)',
          border: '1px solid rgba(245, 158, 11, 0.2)',
        };
      case 'primary':
      default:
        return {
          background: 'var(--primary-glow)',
          color: 'hsl(248, 90%, 75%)',
          border: '1px solid hsla(248, 85%, 65%, 0.15)',
        };
    }
  };

  return (
    <span style={{ ...styles, ...getColors() }}>
      {children}
    </span>
  );
};

export default Badge;
