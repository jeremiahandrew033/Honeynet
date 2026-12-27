import React, { useMemo, useRef, useState } from 'react';
import {
  Bar,
  BarChart,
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
  const hasRenderedOnce = useRef(false);
  const [hidden, setHidden] = useState<Record<SeriesKey, boolean>>({
    malicious_count: false,
    suspicious_count: false,
    benign_count: false,
  });

  const chronological = useMemo(() => {
    return [...timeline].sort((a, b) => a.time_bucket.localeCompare(b.time_bucket));
  }, [timeline]);

  const summaryText = useMemo(() => {
    let totalSessions = 0;
    let activeBuckets = 0;
    for (const b of chronological) {
      const count = (b.malicious_count || 0) + (b.suspicious_count || 0) + (b.benign_count || 0);
      if (count > 0) {
        totalSessions += count;
        activeBuckets += 1;
      }
    }
    if (totalSessions === 0) {
      return `0 sessions recorded across ${chronological.length} UTC intervals.`;
    }
    return `${totalSessions.toLocaleString()} ${totalSessions === 1 ? 'session' : 'sessions'} recorded across ${activeBuckets} active ${activeBuckets === 1 ? 'interval' : 'intervals'}.`;
  }, [chronological]);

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

  const animateInitial = !prefersReduced && !hasRenderedOnce.current;
  if (!hasRenderedOnce.current) {
    hasRenderedOnce.current = true;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
        <span style={{ fontSize: '12px', color: 'var(--ds-text-secondary)' }}>{summaryText}</span>
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }} role="group" aria-label="Toggle timeline series">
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
                  border: '1px solid var(--ds-border)',
                  background: isOff ? 'transparent' : 'var(--ds-surface-elevated)',
                  color: isOff ? 'var(--ds-text-muted)' : 'var(--ds-text-primary)',
                  fontSize: '11.5px',
                  cursor: 'pointer',
                  opacity: isOff ? 0.55 : 1,
                  transition: 'opacity 140ms ease, background-color 140ms ease',
                }}
              >
                <span style={{ width: '8px', height: '8px', borderRadius: '2px', background: s.color }} />
                <span>{s.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="soc-timeline-plot" style={{ width: '100%', height: 220 }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={chronological} margin={{ ...chartMargin, right: 16 }} barCategoryGap="24%">
            <CartesianGrid stroke={chartPalette.grid} vertical={false} />
            <XAxis
              dataKey="time_bucket"
              {...chartAxisProps}
              tickFormatter={(v) => String(v).slice(11, 16) || String(v)}
              padding={{ left: 6, right: 6 }}
              minTickGap={24}
            />
            <YAxis {...chartAxisProps} allowDecimals={false} width={34} />
            <Tooltip
              cursor={{ fill: 'rgba(255, 160, 0, 0.08)' }}
              content={<ChartTooltip labelFormatter={formatBucketLabel} />}
            />
            {SERIES.map((s) =>
              hidden[s.key] ? null : (
                <Bar
                  key={s.key}
                  dataKey={s.key}
                  name={s.label}
                  stackId="sessions"
                  fill={s.color}
                  maxBarSize={22}
                  radius={[2, 2, 0, 0]}
                  isAnimationActive={animateInitial}
                  animationDuration={300}
                />
              )
            )}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
});
