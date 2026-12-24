export const chartPalette = {
  primaryBlue: '#3B82F6',
  cyan: '#06B6D4',
  indigo: '#818CF8',
  purple: '#A78BFA',
  teal: '#14B8A6',
  warning: '#F59E0B',
  high: '#F97316',
  critical: '#EF4444',
  success: '#22C55E',
  muted: '#7C8DA3',
  grid: 'rgba(148, 163, 184, 0.12)',
  axis: '#94A3B8',
  track: 'rgba(148, 163, 184, 0.10)',
} as const;

export const chartAxisProps = {
  stroke: chartPalette.axis,
  tick: { fill: chartPalette.axis, fontSize: 11, fontFamily: 'var(--font-mono)' },
  tickLine: false,
  axisLine: { stroke: 'rgba(148, 163, 184, 0.18)' },
} as const;

export const chartMargin = { top: 8, right: 12, left: -12, bottom: 0 } as const;
