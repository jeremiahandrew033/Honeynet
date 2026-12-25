import React from 'react';
import { useReadingHighlight } from './useTelemetryMotion';
import type { LucideIcon } from 'lucide-react';

export type MetricTone = 'default' | 'info' | 'success' | 'warning' | 'critical';

interface MetricCardProps {
  label: string;
  value: string | number | null | undefined;
  context: string;
  icon: LucideIcon;
  tone?: MetricTone;
  loading?: boolean;
  definition?: string;
  onClick?: () => void;
}

export const MetricCard: React.FC<MetricCardProps> = React.memo(({
  label,
  value,
  context,
  icon: Icon,
  tone = 'default',
  loading = false,
  definition,
  onClick,
}) => {
  const valueRef = useReadingHighlight(loading ? null : value);
  return (
    <article
      className={`soc-metric-card tone-${tone}`}
      title={definition}
      aria-label={definition ? `${label}: ${definition}` : label}
      onClick={onClick}
      role={onClick ? 'button' : undefined}
      tabIndex={onClick ? 0 : undefined}
      onKeyDown={onClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick(); } } : undefined}
      style={onClick ? { cursor: 'pointer' } : undefined}
    >
      <div className="soc-metric-head">
        <span className="soc-metric-label">{label}</span>
        <Icon size={16} className="soc-metric-icon" aria-hidden="true" />
      </div>
      {loading ? (
        <div className="soc-skeleton soc-skeleton-val" aria-hidden="true" />
      ) : (
        <div ref={valueRef} className="soc-metric-value">
          {value === null || value === undefined ? '—' : value}
        </div>
      )}
      <div className="soc-metric-context">
        {loading ? <span className="soc-skeleton soc-skeleton-ctx" aria-hidden="true" /> : context}
      </div>
    </article>
  );
});
