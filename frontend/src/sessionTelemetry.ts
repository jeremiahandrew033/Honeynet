import type { LiveEvent, SessionRecord } from './types.ts';

// The detail endpoint returns the first 200 records. Keep those for evidence
// links, plus a bounded window of records observed through the shared feed.
export const DETAIL_LIMIT = 200;
export const FEED_LIMIT = 500;

export function eventTime(value: string | null | undefined) {
  if (!value || typeof value !== 'string') return NaN;
  // SQLite timestamps without an explicit offset are UTC in this API.
  const stamp = value.trim().replace(' ', 'T');
  return Date.parse(/(Z|[+-]\d\d:?\d\d)$/i.test(stamp) ? stamp : stamp + 'Z');
}

export function workspaceTime(value: string | null | undefined) {
  const ms = eventTime(value);
  return Number.isFinite(ms) ? new Date(ms).toISOString().slice(0, 19).replace('T', ' ') + ' UTC' : '—';
}

export function sessionStatus(record: SessionRecord) {
  if (record.status === 'active') return 'active';
  if (record.status === 'closed' || record.end_time) return 'closed';
  return 'unknown';
}

export function newestSession(snapshot: SessionRecord, sessions: SessionRecord[]) {
  const current = sessions.find(row => row.session_id === snapshot.session_id);
  if (!current) return snapshot;
  const before = eventTime(snapshot.updated_at);
  const after = eventTime(current.updated_at);
  return Number.isFinite(after) && (!Number.isFinite(before) || after >= before) ? current : snapshot;
}

function chronological(a: LiveEvent, b: LiveEvent) {
  const left = eventTime(a.timestamp);
  const right = eventTime(b.timestamp);
  if (Number.isFinite(left) !== Number.isFinite(right)) return Number.isFinite(left) ? -1 : 1;
  return left - right || a.id - b.id;
}

export function mergeEvents(sessionId: string, snapshot: LiveEvent[], feed: LiveEvent[], previous: LiveEvent[] = []) {
  const rows = new Map<number, LiveEvent>();
  const belongs = (row: LiveEvent) => row?.session_id === sessionId && Number.isSafeInteger(row.id);
  for (const row of snapshot) {
    if (belongs(row)) rows.set(row.id, row);
  }
  const retained = rows.size;
  for (const row of previous) {
    if (belongs(row) && !rows.has(row.id)) rows.set(row.id, row);
  }
  const before = rows.size;
  for (const row of feed) {
    if (belongs(row) && !rows.has(row.id)) rows.set(row.id, row);
  }
  // Entries are immutable. Avoid sorting and rerendering on unrelated updates.
  if (rows.size === before && before === previous.length && previous.every(row => rows.get(row.id) === row)) {
    return previous;
  }
  const ordered = Array.from(rows.values());
  if (ordered.length > retained + FEED_LIMIT) {
    const latest = ordered.splice(retained).sort((a, b) => b.id - a.id);
    ordered.push(...latest.slice(0, FEED_LIMIT));
  }
  return ordered.sort(chronological);
}

// The stream and snapshots overlap. Rows are immutable, and a slow snapshot
// must not evict events that arrived while the request was in flight.
export function mergeLiveFeed(previous: LiveEvent[], incoming: LiveEvent[]) {
  const seen = new Set(previous.map(row => row.id));
  const additions = incoming.filter(row => {
    if (!Number.isSafeInteger(row?.id) || seen.has(row.id)) return false;
    seen.add(row.id);
    return true;
  });
  if (!additions.length) return previous;
  const newestFirst = (a: LiveEvent, b: LiveEvent) => {
    const left = eventTime(a.timestamp);
    const right = eventTime(b.timestamp);
    if (Number.isFinite(left) !== Number.isFinite(right)) return Number.isFinite(left) ? -1 : 1;
    return right - left || b.id - a.id;
  };
  if (additions.length === 1 && (!previous.length || newestFirst(additions[0], previous[0]) < 0)) {
    return [additions[0], ...previous].slice(0, FEED_LIMIT);
  }
  return [...additions, ...previous].sort(newestFirst).slice(0, FEED_LIMIT);
}
