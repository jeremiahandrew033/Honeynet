import React from 'react';

interface TooltipEntry {
  name?: string;
  value?: number | string;
  color?: string;
  dataKey?: string;
}

interface ChartTooltipProps {
  active?: boolean;
  payload?: TooltipEntry[];
  label?: string | number;
  labelFormatter?: (label: string | number) => string;
  valueSuffix?: string;
  totalForPercent?: number;
}

export const ChartTooltip: React.FC<ChartTooltipProps> = ({
  active,
  payload,
  label,
  labelFormatter,
  valueSuffix = '',
  totalForPercent,
}) => {
  if (!active || !payload || payload.length === 0) return null;

  const formattedLabel =
    label !== undefined && label !== null
      ? labelFormatter
        ? labelFormatter(label)
        : String(label)
      : '';

  return (
    <div
      style={{
        backgroundColor: 'var(--ds-surface-elevated, #161C24)',
        border: '1px solid var(--ds-border, #252D38)',
        borderRadius: '8px',
        padding: '12px 14px',
        boxShadow: '0 8px 24px rgba(0, 0, 0, 0.55)',
        minWidth: '170px',
        maxWidth: '280px',
        pointerEvents: 'none',
      }}
    >
      {formattedLabel && (
        <div
          className="mono"
          style={{
            fontSize: '11px',
            color: 'var(--ds-text-secondary, #94A3B8)',
            marginBottom: '8px',
            paddingBottom: '6px',
            borderBottom: '1px solid var(--ds-border, #252D38)',
          }}
        >
          {formattedLabel}
        </div>
      )}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
        {payload.map((entry, idx) => {
          const numVal = typeof entry.value === 'number' ? entry.value : Number(entry.value);
          const pct =
            totalForPercent && totalForPercent > 0 && Number.isFinite(numVal)
              ? ` (${((numVal / totalForPercent) * 100).toFixed(0)}%)`
              : '';
          return (
            <div
              key={`${entry.dataKey ?? entry.name ?? idx}`}
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '14px',
                fontSize: '12px',
              }}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', color: 'var(--ds-text-primary, #F1F5F9)' }}>
                <span
                  style={{
                    width: '8px',
                    height: '8px',
                    borderRadius: '2px',
                    backgroundColor: entry.color || '#3B82F6',
                    flexShrink: 0,
                  }}
                />
                <span>{entry.name}</span>
              </span>
              <span
                className="mono"
                style={{
                  fontWeight: 600,
                  fontVariantNumeric: 'tabular-nums',
                  color: 'var(--ds-text-primary, #F1F5F9)',
                }}
              >
                {entry.value}{valueSuffix}{pct}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};
