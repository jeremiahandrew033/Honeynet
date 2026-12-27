import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeEventsPerMinute,
  computeReplayDelayMs,
  isCommandActivityEvent,
  resolveLiveEventsPerMinute,
  summaryBucketsToTimeline,
} from '../src/telemetryMetrics.ts';

test('events per minute is relative to wall-clock UTC and reaches zero after 60s inactivity', () => {
  const nowMs = Date.parse('2026-12-25T12:45:00.000Z');
  const events = [
    { timestamp: '2026-12-25T12:44:55.000Z' }, // 5s ago -> included
    { timestamp: '2026-12-25T12:44:00.000Z' }, // exact 60s boundary -> included
    { timestamp: '2026-12-25T12:43:59.999Z' }, // 60.001s ago -> excluded
    { timestamp: '2026-12-25T11:00:00.000Z' }, // historical -> excluded
  ];
  assert.equal(computeEventsPerMinute(events, nowMs), 2);

  // 61 seconds later with no new events -> rate must drop to 0
  const afterQuietMs = Date.parse('2026-12-25T12:45:56.000Z');
  assert.equal(computeEventsPerMinute(events, afterQuietMs), 0);
});

test('replay delay uses recorded timestamp differences, genuine idle skipping, and speed scaling', () => {
  // 800ms gap at 1x -> 800ms whether skipIdle is on or off
  const short1x = computeReplayDelayMs('2026-12-25T12:00:00.000Z', '2026-12-25T12:00:00.800Z', 1, true);
  assert.equal(short1x.rawDeltaMs, 800);
  assert.equal(short1x.idleSkipped, false);
  assert.equal(short1x.delayMs, 800);

  // 800ms gap at 2x -> 400ms
  const short2x = computeReplayDelayMs('2026-12-25T12:00:00.000Z', '2026-12-25T12:00:00.800Z', 2, true);
  assert.equal(short2x.delayMs, 400);

  // 12s idle gap: capped to 1500ms when skipIdle=true, preserved as 12000ms when skipIdle=false
  const idleSkipped = computeReplayDelayMs('2026-12-25T12:00:00Z', '2026-12-25T12:00:12Z', 1, true);
  assert.equal(idleSkipped.idleSkipped, true);
  assert.equal(idleSkipped.delayMs, 1500);

  const idlePreserved = computeReplayDelayMs('2026-12-25T12:00:00Z', '2026-12-25T12:00:12Z', 1, false);
  assert.equal(idlePreserved.idleSkipped, false);
  assert.equal(idlePreserved.delayMs, 12000);

  const idlePreserved4x = computeReplayDelayMs('2026-12-25T12:00:00Z', '2026-12-25T12:00:12Z', 4, false);
  assert.equal(idlePreserved4x.delayMs, 3000);
});

test('authoritative summary buckets preserve sub-hour 12:41 UTC malicious session in 15m range', () => {
  const buckets = Array.from({ length: 15 }, (_, i) => {
    const min = 30 + i;
    const is1241 = min === 41;
    return {
      bucket_start: `2026-12-25T12:${String(min).padStart(2, '0')}:00Z`,
      session_count: is1241 ? 1 : 0,
      malicious_count: is1241 ? 1 : 0,
      suspicious_count: 0,
      benign_count: 0,
    };
  });
  const timeline = summaryBucketsToTimeline(buckets);
  assert.equal(timeline.length, 15);
  assert.equal(timeline.reduce((s, b) => s + b.malicious_count, 0), 1);
  assert.equal(timeline[11].time_bucket, '2026-12-25T12:41:00Z');
  assert.equal(timeline[11].malicious_count, 1);
});

test('command activity definition matches both cowrie.command.input and cowrie.command.failed', () => {
  assert.equal(isCommandActivityEvent('cowrie.command.input'), true);
  assert.equal(isCommandActivityEvent('cowrie.command.failed'), true);
  assert.equal(isCommandActivityEvent('cowrie.login.failed'), false);
});

test('resolveLiveEventsPerMinute preserves >500 ev/min bursts above 500-event buffer cap and decays to 0 after 60s', () => {
  const nowMs = Date.parse('2026-12-25T12:45:00.000Z');
  // Client buffer capped at 500 recent events
  const cappedClientEvents = Array.from({ length: 500 }, (_, i) => ({
    timestamp: new Date(nowMs - (i % 30) * 1000).toISOString(),
  }));
  assert.equal(computeEventsPerMinute(cappedClientEvents, nowMs), 500);

  // Authoritative fresh server snapshot reports 780 events in last 60s
  assert.equal(
    resolveLiveEventsPerMinute(cappedClientEvents, nowMs, 780, nowMs - 2000),
    780,
  );

  // 65 seconds later with no new events: even if old server count was 780, rate MUST decay to 0
  const quietMs = nowMs + 65_000;
  assert.equal(
    resolveLiveEventsPerMinute(cappedClientEvents, quietMs, 780, nowMs - 2000),
    0,
  );
});
