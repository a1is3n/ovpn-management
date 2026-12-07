import React, { useState, useRef, useEffect } from 'react';
import { ChevronDown } from 'lucide-react';

interface SelectOption {
  value: string;
  label: string;
}

interface SelectProps {
  value: string;
  onChange: (value: string) => void;
  options: SelectOption[];
  placeholder?: string;
}

const Select: React.FC<SelectProps> = ({ value, onChange, options, placeholder = '— Seçiniz —' }) => {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  const selected = options.find(o => o.value === value);

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  return (
    <div ref={ref} style={{ position: 'relative', width: '100%' }}>
      <button
        type="button"
        onClick={() => setOpen(p => !p)}
        style={{
          width: '100%',
          background: 'hsla(220, 20%, 100%, 0.04)',
          border: '1px solid var(--border)',
          borderRadius: 'var(--radius-md)',
          padding: '0.8rem 2.5rem 0.8rem 1rem',
          color: selected ? 'var(--text-primary)' : 'var(--text-muted)',
          fontSize: '0.95rem',
          textAlign: 'left',
          cursor: 'pointer',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          transition: 'var(--transition-fast)',
          outline: 'none',
        }}
      >
        <span style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{selected ? selected.label : placeholder}</span>
        <ChevronDown size={16} style={{ flexShrink: 0, opacity: 0.6, transform: open ? 'rotate(180deg)' : 'none', transition: '0.2s' }} />
      </button>

      {open && (
        <div style={{
          position: 'absolute',
          top: 'calc(100% + 4px)',
          left: 0,
          right: 0,
          background: 'hsl(222, 30%, 10%)',
          border: '1px solid var(--border)',
          borderRadius: 'var(--radius-md)',
          zIndex: 100,
          overflow: 'hidden',
          boxShadow: '0 8px 24px rgba(0,0,0,0.4)',
        }}>
          {[{ value: '', label: placeholder }, ...options].map(opt => (
            <div
              key={opt.value}
              onClick={() => { onChange(opt.value); setOpen(false); }}
              style={{
                padding: '0.7rem 1rem',
                cursor: 'pointer',
                color: opt.value === value ? 'var(--accent)' : 'var(--text-primary)',
                background: opt.value === value ? 'hsla(186,100%,48%,0.08)' : 'transparent',
                fontSize: '0.9rem',
                transition: '0.15s',
              }}
              onMouseEnter={e => (e.currentTarget.style.background = 'hsla(220,20%,100%,0.06)')}
              onMouseLeave={e => (e.currentTarget.style.background = opt.value === value ? 'hsla(186,100%,48%,0.08)' : 'transparent')}
            >
              {opt.label}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default Select;
