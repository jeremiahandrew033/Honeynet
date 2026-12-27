export const chartPalette = {
  primaryBlue: '#60A5FA',
  cyan: '#FFA000',
  indigo: '#94A3B8',
  purple: '#A78BFA',
  teal: '#35D39A',
  warning: '#FBBF24',
  high: '#F97316',
  critical: '#F87171',
  success: '#35D39A',
  muted: '#8C95A3',
  grid: 'rgba(169, 176, 187, 0.10)',
  axis: '#A9B0BB',
  track: 'rgba(169, 176, 187, 0.10)',
} as const;

export const chartAxisProps = {
  stroke: chartPalette.axis,
  tick: { fill: chartPalette.axis, fontSize: 11, fontFamily: 'var(--font-mono)' },
  tickLine: false,
  axisLine: { stroke: 'rgba(148, 163, 184, 0.18)' },
} as const;

export const chartMargin = { top: 8, right: 12, left: -12, bottom: 0 } as const;
