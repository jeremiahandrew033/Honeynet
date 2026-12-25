import assert from 'node:assert/strict';
import test from 'node:test';
import { FEED_LIMIT, mergeEvents, mergeLiveFeed, newestSession, sessionStatus, workspaceTime } from '../src/sessionTelemetry.ts';

const event = (id, session_id = 'A', timestamp = '2026-12-24 01:02:03') => ({ id, session_id, timestamp });

test('keep snapshot evidence, de-duplicate replayed records and ignore other sessions', () => {
  const initial = [event(3), event(1), event(2, 'B')];
  const events = mergeEvents('A', initial, [event(1), event(4), event(1, 'B')]);
  assert.deepEqual(events.map(r => r.id), [1, 3, 4]);
  assert.equal(events[0], initial[1]);
  assert.equal(mergeEvents('A', initial, [event(4), event(5, 'B')], events), events);
  assert.deepEqual(mergeEvents('B', [], [event(7, 'B')], events), [event(7, 'B')]);
});

test('sort delayed arrivals chronologically with stable ID ties and malformed dates last', () => {
  const feed = [event(20, 'A', 'not a date'), event(19, 'A', '2026-12-24T03:02:02+02:00'), event(8)];
  assert.deepEqual(mergeEvents('A', [event(7)], feed).map(r => r.id), [19, 7, 8, 20]);
  assert.equal(workspaceTime(feed[1].timestamp), '2026-12-24 01:02:02 UTC');
  assert.equal(workspaceTime('2026-12-24 01:02:03'), '2026-12-24 01:02:03 UTC');
  assert.equal(workspaceTime(null), '—');
});

test('bound new feed rows without losing opening evidence or clearing a quiet session', () => {
  const snapshot = [event(1)];
  const feed = Array.from({ length: FEED_LIMIT + 20 }, (_, n) => event(n + 2));
  const rows = mergeEvents('A', snapshot, feed);
  assert.equal(rows.length, FEED_LIMIT + 1);
  assert.equal(rows[0], snapshot[0]);
  assert.equal(rows[1].id, 22);
  assert.equal(rows.at(-1), feed.at(-1));
  assert.equal(mergeEvents('A', snapshot, [], rows), rows);
});

test('ignore older or unrelated session metadata and respect explicit closure', () => {
  const snapshot = { session_id: 'A', updated_at: '2026-12-24 01:00:00', status: 'active', end_time: '2026-12-24T01:00:00Z' };
  const current = { ...snapshot, updated_at: '2026-12-24 02:00:00', status: 'closed' };
  assert.equal(newestSession(snapshot, [current]), current);
  assert.equal(newestSession(current, [snapshot]), current);
  assert.equal(newestSession(snapshot, [{ ...current, session_id: 'B' }]), snapshot);
  assert.equal(sessionStatus(snapshot), 'active');
  assert.equal(sessionStatus(current), 'closed');
  assert.equal(sessionStatus({ end_time: '2026-12-24T02:00:00Z' }), 'closed');
  assert.equal(sessionStatus({}), 'unknown');
});

test('a late snapshot cannot evict streamed rows or duplicate a replayed ID', () => {
  const stream = [event(4), event(3)];
  const result = mergeLiveFeed(stream, [event(2), event(2), event(1), event(3)]);
  assert.deepEqual(result.map(row => row.id), [4, 3, 2, 1]);
  assert.equal(mergeLiveFeed(result, [event(3), event(1)]), result);
  assert.deepEqual(mergeLiveFeed(result, [event(5, 'A', 'invalid')]).map(r => r.id), [4, 3, 2, 1, 5]);
});

test('feed stays bounded and respects event time before arrival ID', () => {
  const feed = mergeLiveFeed([], Array.from({length: FEED_LIMIT + 5}, (_, i) => event(i)));
  assert.equal(feed.length, FEED_LIMIT);
  assert.equal(feed.at(-1).id, 5);
  const next = mergeLiveFeed(feed, [event(1, 'A', '2026-12-25 00:00:00')]);
  assert.equal(next.length, FEED_LIMIT);
  assert.equal(next[0].id, 1);
});
