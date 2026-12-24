import React from 'react';
import { chartPalette } from './chartTheme';

export interface RankedBarItem {
  key: string;
  label: string;
  value: number;
  secondary?: string;
  color?: string;
  mono?: boolean;
}

interface RankedBarChartProps {
  items: RankedBarItem[];
  emptyMessage: string;
  ariaLabel: string;
}

export const RankedBarChart: React.FC<RankedBarChartProps> = React.memo(({
  items,
  emptyMessage,
  ariaLabel,
}) => {
  if (items.length === 0) {
    return (
      <p style={{ fontSize: '12.5px', color: 'var(--ds-text-muted, #7C8DA3)', margin: 0 }}>
        {emptyMessage}
      </p>
    );
  }

  const maxVal = Math.max(1, ...items.map((i) => i.value));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }} role="list" aria-label={ariaLabel}>
      {items.map((item) => {
        const pct = item.value <= 0 ? 0 : Math.max(2, (item.value / maxVal) * 100);
        const barColor = item.color || chartPalette.primaryBlue;
        return (
          <div key={item.key} role="listitem" style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
            <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: '10px', fontSize: '12.5px' }}>
              <span
                className={item.mono ? 'mono' : undefined}
                style={{
                  color: 'var(--ds-text-primary, #F1F5F9)',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
                title={item.label}
              >
                {item.label}
              </span>
              <span
                className="mono"
                style={{
                  fontVariantNumeric: 'tabular-nums',
                  color: 'var(--ds-text-secondary, #94A3B8)',
                  whiteSpace: 'nowrap',
                  flexShrink: 0,
                }}
              >
                <strong style={{ color: 'var(--ds-text-primary, #F1F5F9)', fontWeight: 600 }}>
                  {item.value.toLocaleString()}
                </strong>
                {item.secondary ? ` · ${item.secondary}` : ''}
              </span>
            </div>
            <div
              style={{
                height: '6px',
                borderRadius: '3px',
                background: chartPalette.track,
                overflow: 'hidden',
              }}
            >
              <div
                style={{
                  height: '100%',
                  width: `${pct}%`,
                  backgroundColor: barColor,
                  borderRadius: '3px',
                  transition: 'width 200ms ease',
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
});
