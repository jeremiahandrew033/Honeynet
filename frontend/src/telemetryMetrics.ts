import { eventTime } from './sessionTelemetry.ts';
import type { TimelineBucket } from './types.ts';

export interface SummaryBucketLike {
  bucket_start: string;
  session_count?: number;
  malicious_count?: number;
  suspicious_count?: number;
  benign_count?: number;
}

export function isCommandActivityEvent(eventType: string | null | undefined): boolean {
  return eventType === 'cowrie.command.input' || eventType === 'cowrie.command.failed';
}

/**
 * Compute events per minute relative to wall-clock UTC time `nowMs`.
 * Drops to 0 once no events have occurred within the trailing 60 seconds.
 */
export function computeEventsPerMinute(
  events: ReadonlyArray<{ timestamp?: string | null }>,
  nowMs: number = Date.now(),
): number {
  if (!events.length || !Number.isFinite(nowMs)) return 0;
  const windowStart = nowMs - 60_000;
  const maxSkew = nowMs + 5_000;
  let count = 0;
  for (const ev of events) {
    const ms = eventTime(ev?.timestamp);
    if (Number.isFinite(ms) && ms >= windowStart && ms <= maxSkew) {
      count += 1;
    }
  }
  return count;
}

/**
 * Resolve live events/min combining the client buffer with the authoritative
 * server `events_last_60s` snapshot so >500 ev/min bursts are never artificially
 * capped by the 500-event browser buffer, while still decaying cleanly to 0
 * once 60 seconds of inactivity elapse.
 */
export function resolveLiveEventsPerMinute(
  events: ReadonlyArray<{ timestamp?: string | null }>,
  nowMs: number = Date.now(),
  serverEventsLast60s?: number | null,
  serverSyncAtMs?: number | null,
): number {
  const localRate = computeEventsPerMinute(events, nowMs);
  if (
    typeof serverEventsLast60s !== 'number' ||
    !Number.isFinite(serverEventsLast60s) ||
    serverEventsLast60s <= localRate ||
    typeof serverSyncAtMs !== 'number' ||
    !Number.isFinite(serverSyncAtMs)
  ) {
    return localRate;
  }
  const elapsedMs = nowMs - serverSyncAtMs;
  // Only honor the server burst count while the server snapshot is fresh (<12s)
  // and at least one event in the client buffer is still within the trailing 60s window.
  if (elapsedMs < -5_000 || elapsedMs > 12_000 || localRate === 0) {
    return localRate;
  }
  return Math.max(localRate, Math.round(serverEventsLast60s));
}

/**
 * Compute replay delay in milliseconds from recorded event timestamps.
 * - Uses actual timestamp delta when valid.
 * - Caps idle gaps (>1500ms) to 1500ms when `skipIdle` is enabled.
 * - Preserves real intervals (up to 30s safety ceiling) when `skipIdle` is disabled.
 * - Scales by playback `speed` with a 50ms minimum frame timer.
 */
export function computeReplayDelayMs(
  currentTimestamp: string | null | undefined,
  nextTimestamp: string | null | undefined,
  speed: number = 1,
  skipIdle: boolean = true,
): { delayMs: number; rawDeltaMs: number | null; idleSkipped: boolean } {
  const safeSpeed = Number.isFinite(speed) && speed > 0 ? speed : 1;
  const curMs = eventTime(currentTimestamp);
  const nxtMs = eventTime(nextTimestamp);

  if (!Number.isFinite(curMs) || !Number.isFinite(nxtMs) || nxtMs < curMs) {
    return {
      delayMs: Math.max(50, Math.round(600 / safeSpeed)),
      rawDeltaMs: null,
      idleSkipped: false,
    };
  }

  const rawDeltaMs = nxtMs - curMs;
  const IDLE_CAP_MS = 1500;
  const MAX_REALTIME_WAIT_MS = 30_000;
  const MIN_STEP_MS = 180;

  const idleSkipped = skipIdle && rawDeltaMs > IDLE_CAP_MS;
  const baseMs = skipIdle
    ? Math.max(MIN_STEP_MS, Math.min(rawDeltaMs, IDLE_CAP_MS))
    : Math.max(MIN_STEP_MS, Math.min(rawDeltaMs, MAX_REALTIME_WAIT_MS));

  return {
    delayMs: Math.max(50, Math.round(baseMs / safeSpeed)),
    rawDeltaMs,
    idleSkipped,
  };
}

/**
 * Map authoritative backend summary buckets directly to AttackTimelineChart buckets.
 */
export function summaryBucketsToTimeline(buckets: ReadonlyArray<SummaryBucketLike>): TimelineBucket[] {
  return buckets.map((b) => ({
    time_bucket: b.bucket_start,
    session_count: b.session_count ?? 0,
    malicious_count: b.malicious_count ?? 0,
    suspicious_count: b.suspicious_count ?? 0,
    benign_count: b.benign_count ?? 0,
  }));
}
