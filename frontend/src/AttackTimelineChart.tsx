import React, { useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useReducedMotion } from 'motion/react';
import { chartAxisProps, chartMargin, chartPalette } from './chartTheme';
import { ChartTooltip } from './ChartTooltip';
import type { TimelineBucket } from './types';

interface AttackTimelineChartProps {
  timeline: TimelineBucket[];
  loading: boolean;
  syncError: boolean;
}

const SERIES = [
  { key: 'malicious_count', label: 'Malicious', color: chartPalette.critical },
  { key: 'suspicious_count', label: 'Suspicious', color: chartPalette.warning },
  { key: 'benign_count', label: 'Benign', color: chartPalette.success },
] as const;

type SeriesKey = (typeof SERIES)[number]['key'];

function formatBucketLabel(bucket: string | number): string {
  const s = String(bucket);
  if (s.includes('T')) return s.slice(5, 16).replace('T', ' ') + ' UTC';
  if (s.length >= 16) return s.slice(5, 16) + ' UTC';
  return s;
}

export const AttackTimelineChart: React.FC<AttackTimelineChartProps> = React.memo(({
  timeline,
  loading,
  syncError,
}) => {
  const prefersReduced = useReducedMotion();
  const [hidden, setHidden] = useState<Record<SeriesKey, boolean>>({
    malicious_count: false,
    suspicious_count: false,
    benign_count: false,
  });

  const chronological = useMemo(() => {
    return [...timeline].sort((a, b) => a.time_bucket.localeCompare(b.time_bucket));
  }, [timeline]);

  const toggleSeries = (key: SeriesKey) => {
    setHidden((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  if (loading && chronological.length === 0) {
    return (
      <div className="soc-chart-skeleton" aria-busy="true" aria-label="Loading activity timeline">
        <div className="soc-skeleton" style={{ width: '100%', height: '210px', borderRadius: '6px' }} />
      </div>
    );
  }

  if (chronological.length === 0) {
    return (
      <div className="soc-chart-empty" role="status">
        <strong>{syncError ? 'Timeline unavailable' : 'No timeline intervals recorded'}</strong>
        <span>{syncError ? 'Backend telemetry could not be refreshed.' : 'Activity buckets appear once sessions are recorded.'}</span>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }} role="group" aria-label="Toggle timeline series">
          {SERIES.map((s) => {
            const isOff = hidden[s.key];
            return (
              <button
                key={s.key}
                type="button"
                aria-pressed={!isOff}
                onClick={() => toggleSeries(s.key)}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '3px 8px',
                  borderRadius: '4px',
                  border: '1px solid var(--ds-border, #252D38)',
                  background: isOff ? 'transparent' : 'var(--ds-surface-elevated, #161C24)',
                  color: isOff ? 'var(--ds-text-muted, #7C8DA3)' : 'var(--ds-text-primary, #F1F5F9)',
                  fontSize: '12px',
                  cursor: 'pointer',
                  opacity: isOff ? 0.55 : 1,
                  transition: 'opacity 150ms ease, background-color 150ms ease',
                }}
              >
                <span style={{ width: '8px', height: '8px', borderRadius: '2px', background: s.color }} />
                <span>{s.label}</span>
              </button>
            );
          })}
        </div>
        <span className="mono" style={{ fontSize: '11px', color: 'var(--ds-text-muted, #7C8DA3)' }}>
          {chronological.length} time buckets (UTC)
        </span>
      </div>

      <div style={{ width: '100%', height: 220 }}>
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={chronological} margin={{ ...chartMargin, right: 22 }}>
            <CartesianGrid stroke={chartPalette.grid} vertical={false} />
            <XAxis
              dataKey="time_bucket"
              {...chartAxisProps}
              tickFormatter={(v) => String(v).slice(11, 16) || String(v)}
              padding={{ left: 10, right: 12 }}
              minTickGap={24}
            />
            <YAxis {...chartAxisProps} allowDecimals={false} width={36} />
            <Tooltip
              cursor={{ stroke: 'rgba(148, 163, 184, 0.35)', strokeDasharray: '3 3' }}
              content={<ChartTooltip labelFormatter={formatBucketLabel} />}
            />
            {SERIES.map((s) =>
              hidden[s.key] ? null : (
                <Area
                  key={s.key}
                  type="linear"
                  dataKey={s.key}
                  name={s.label}
                  stroke={s.color}
                  strokeWidth={2}
                  fill={s.color}
                  fillOpacity={0.1}
                  activeDot={{ r: 4, strokeWidth: 0 }}
                  isAnimationActive={!prefersReduced && chronological.length <= 40}
                  animationDuration={350}
                />
              ),
            )}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
});
