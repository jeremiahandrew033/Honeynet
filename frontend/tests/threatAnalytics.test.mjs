import assert from 'node:assert/strict';
import test from 'node:test';
import { indicators, isFlagged, modelScore, sessionTrend } from '../src/threatAnalytics.ts';

const session = (start_time, predicted_label = null) => ({ start_time, predicted_label });

test('UTC hours include empty buckets and exclude the previous window and invalid dates', () => {
  const latest = session('2026-12-24T01:15:00+02:00', 'SUSPICIOUS');
  const first = session('2026-12-23 12:00:00', 'MALICIOUS');
  const trend = sessionTrend([latest, first, session('2026-12-23 11:59:59'), session('invalid')], 'hour');
  assert.equal(trend.length, 12);
  assert.equal(trend[0].start, Date.UTC(2026, 11, 23, 12));
  assert.deepEqual(trend[0].rows, [first]);
  assert.deepEqual(trend.at(-1).rows, [latest]);
  assert.equal(trend.flatMap(b => b.rows).length, 2);
  assert.deepEqual(sessionTrend([session(null)], 'hour'), []);
});

test('day bins span UTC year boundaries and separate labels from observed behavior', () => {
  const recent = { ...session('2026-01-01T00:00:00Z', 'BENIGN'), commands_count: 4, downloads_count: 2 };
  const trend = sessionTrend([recent, session('2025-12-31T23:59:59Z', 'MALICIOUS'),
    session('2025-12-31T18:00:00Z', 'SUSPICIOUS'), session('2025-12-31T12:00:00Z')], 'day');
  assert.equal(trend.length, 7);
  assert.equal(trend[5].rows.filter(isFlagged).length, 2);
  assert.equal(trend[6].rows.filter(isFlagged).length, 0);
  assert.deepEqual(indicators.filter(i => i.matches(recent)).map(i => i.name), ['Downloads', 'Commands']);
  assert.deepEqual(sessionTrend([], 'day'), []);
});

test('missing and out-of-range scores stay distinct from a genuine zero', () => {
  for (const input of [null, undefined, -1, 1.1, Infinity, NaN, '0']) assert.equal(modelScore(input), null);
  for (const input of [0, 0.6354, 1]) assert.equal(modelScore(input), input);
});
