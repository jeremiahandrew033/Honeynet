import { eventTime } from './sessionTelemetry.ts';
import type { SessionRecord } from './types.ts';

export const classes = [
  { label: 'Malicious', value: 'MALICIOUS' },
  { label: 'Suspicious', value: 'SUSPICIOUS' },
  { label: 'Benign', value: 'BENIGN' },
  { label: 'Unclassified', value: null },
] as const;

export const indicators = [
  { name: 'Reconnaissance', matches: (s: SessionRecord) => s.has_recon_command === 1 },
  { name: 'Root attempt', matches: (s: SessionRecord) => s.has_root_attempt === 1 },
  { name: 'Suspicious tool', matches: (s: SessionRecord) => s.has_suspicious_tool === 1 },
  { name: 'Downloads', matches: (s: SessionRecord) => s.downloads_count > 0 },
  { name: 'Commands', matches: (s: SessionRecord) => s.commands_count > 0 },
];

export function modelScore(value: number | null) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1 ? value : null;
}

export function isFlagged(s: SessionRecord) {
  return s.predicted_label === 'MALICIOUS' || s.predicted_label === 'SUSPICIOUS';
}

export type Interval = 'hour' | 'day';

// Match the drill-down exactly, including gaps. Anchor history to the newest
// observed session so replayed and offline data don't disappear at midnight.
export function sessionTrend(sessions: SessionRecord[], interval: Interval) {
  const step = interval === 'hour' ? 3600000 : 86400000;
  const length = interval === 'hour' ? 12 : 7;
  const valid = sessions.map(row => ({ row, time: eventTime(row.start_time) }))
    .filter(item => Number.isFinite(item.time));
  if (!valid.length) return [];
  const end = Math.floor(Math.max(...valid.map(item => item.time)) / step) * step;
  const buckets = Array.from({ length }, (_, index) => ({
    start: end - (length - 1 - index) * step,
    rows: [] as SessionRecord[],
  }));
  for (const { row, time } of valid) {
    const index = Math.floor((time - buckets[0].start) / step);
    if (index >= 0) buckets[index].rows.push(row);
  }
  return buckets;
}
