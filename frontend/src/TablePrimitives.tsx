import React, { useState } from 'react';
import { Check, Copy, Search, X } from 'lucide-react';
import { sanitizeTelemetryText } from './tableUtils';
import type { BadgeVariant } from './tableUtils';
import './Tables.css';

export const SeverityBadge: React.FC<{
  label: string;
  variant: BadgeVariant;
  showDot?: boolean;
}> = React.memo(({ label, variant, showDot = true }) => (
  <span className={`soc-sev-badge soc-sev-${variant}`}>
    {showDot && <span className="soc-sev-dot" aria-hidden="true" />}
    <span>{sanitizeTelemetryText(label)}</span>
  </span>
));

export const CopyButton: React.FC<{
  value: string;
  label: string;
}> = React.memo(({ value, label }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const clean = sanitizeTelemetryText(value, '');
    if (!clean || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(clean);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      /* clipboard unavailable */
    }
  };

  return (
    <button
      type="button"
      className={`soc-copy-btn ${copied ? 'copied' : ''}`}
      onClick={(e) => void handleCopy(e)}
      aria-label={copied ? `Copied ${label}` : `Copy ${label}`}
      title={copied ? 'Copied' : `Copy ${label}`}
    >
      {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
    </button>
  );
});

export const SearchInput: React.FC<{
  value: string;
  onChange: (next: string) => void;
  placeholder: string;
  ariaLabel: string;
}> = React.memo(({ value, onChange, placeholder, ariaLabel }) => (
  <div className="soc-search-box">
    <Search size={14} className="soc-search-icon" aria-hidden="true" />
    <input
      type="search"
      className="soc-search-input"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      aria-label={ariaLabel}
      maxLength={128}
    />
    {value && (
      <button
        type="button"
        className="soc-search-clear"
        onClick={() => onChange('')}
        aria-label={`Clear ${ariaLabel}`}
        title="Clear search"
      >
        <X size={13} aria-hidden="true" />
      </button>
    )}
  </div>
));

export const TableSkeleton: React.FC<{ columns: number; rows?: number }> = React.memo(({ columns, rows = 6 }) => (
  <>
    {Array.from({ length: rows }).map((_, rIdx) => (
      <tr key={rIdx} className="soc-ent-row" aria-hidden="true">
        {Array.from({ length: columns }).map((__, cIdx) => (
          <td key={cIdx}>
            <span className="soc-skeleton" style={{ width: cIdx === 0 ? '130px' : '85%', height: '14px' }} />
          </td>
        ))}
      </tr>
    ))}
  </>
));
