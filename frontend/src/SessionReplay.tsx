import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  RotateCcw,
} from 'lucide-react';
import { sanitizeTelemetryText } from './tableUtils';
import { workspaceTime } from './sessionTelemetry';
import { computeReplayDelayMs } from './telemetryMetrics';
import type { LiveEvent } from './types';

interface SessionReplayProps {
  events: LiveEvent[];
  selectedId?: number;
  onSelectEvent: (eventId: number) => void;
}

const SPEEDS = [0.5, 1, 2, 4, 8] as const;

export const SessionReplay: React.FC<SessionReplayProps> = ({ events, selectedId, onSelectEvent }) => {
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<number>(1);
  const [skipIdle, setSkipIdle] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [filterType, setFilterType] = useState('ALL');

  const filtered = useMemo(
    () => events.filter((e) => filterType === 'ALL' || e.event_type === filterType),
    [events, filterType],
  );
  const safeIdx = Math.max(0, filtered.findIndex(event => event.id === selectedId));
  const current = filtered[safeIdx];

  const next = filtered[safeIdx + 1];
  const stepTiming = useMemo(
    () => (current && next ? computeReplayDelayMs(current.timestamp, next.timestamp, speed, skipIdle) : null),
    [current, next, speed, skipIdle],
  );

  useEffect(() => {
    if (!playing || !next || !stepTiming) return;
    const timer = window.setTimeout(() => {
      onSelectEvent(next.id);
      if (safeIdx + 2 >= filtered.length) setPlaying(false);
    }, stepTiming.delayMs);
    return () => window.clearTimeout(timer);
  }, [playing, next, stepTiming, safeIdx, filtered.length, onSelectEvent]);

  function seek(index: number) {
    setPlaying(false);
    if (filtered[index]) onSelectEvent(filtered[index].id);
  }

  if (!events.length) {
    return <p style={{ fontSize: 12, color: 'var(--ds-text-muted)' }}>No events available for replay.</p>;
  }

  return (
    <section
      aria-label="Session Replay"
      style={{
        padding: 10,
        borderRadius: 8,
        border: '1px solid var(--ds-border, #252D38)',
        background: 'var(--ds-bg, #090C10)',
        position: fullscreen ? 'fixed' : 'relative',
        inset: fullscreen ? 16 : undefined,
        zIndex: fullscreen ? 80 : undefined,
        display: 'flex',
        flexDirection: 'column',
        gap: 8,
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 6 }}>
        <strong style={{ fontSize: 12.5 }}>Reconstructed Telemetry Replay</strong>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          <select className="soc-select" aria-label="Replay event filter" value={filterType} onChange={(e) => { const type = e.target.value;
            setFilterType(type);
            setPlaying(false);
            const first = events.find(event => type === 'ALL' || event.event_type === type);
            if (first) onSelectEvent(first.id); }}>
            <option value="ALL">All events ({events.length})</option>
            {Array.from(new Set(events.map((e) => e.event_type))).map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
          <button type="button" className="tw-icon-btn" onClick={() => setFullscreen((v) => !v)} title="Toggle fullscreen replay">
            {fullscreen ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
          </button>
        </div>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
        <button type="button" className="tw-icon-btn" onClick={() => seek(0)} title="Restart">
          <RotateCcw size={13} />
        </button>
        <button type="button" className="tw-icon-btn" disabled={safeIdx === 0} onClick={() => seek(safeIdx - 1)} title="Previous event">
          <ChevronLeft size={13} />
        </button>
        <button type="button" className="tw-icon-btn" disabled={filtered.length < 2} onClick={() => {
          if (!playing && !next) seek(0);
          setPlaying(!playing);
        }} title={playing ? 'Pause' : 'Play'}>
          {playing ? <Pause size={13} /> : <Play size={13} />}
          <span>{playing ? 'Pause' : 'Play'}</span>
        </button>
        <button type="button" className="tw-icon-btn" disabled={safeIdx + 1 >= filtered.length} onClick={() => seek(safeIdx + 1)} title="Next event">
          <ChevronRight size={13} />
        </button>
        <select className="soc-select" aria-label="Playback speed" value={speed} onChange={(e) => setSpeed(Number(e.target.value))}>
          {SPEEDS.map((s) => <option key={s} value={s}>{s}x</option>)}
        </select>
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11.5, color: 'var(--ds-text-secondary)' }}>
          <input type="checkbox" checked={skipIdle} onChange={(e) => setSkipIdle(e.target.checked)} />
          Skip idle
        </label>
      </div>

      <input
        type="range"
        min={0}
        max={Math.max(0, filtered.length - 1)}
        value={safeIdx}
        onChange={(e) => seek(Number(e.target.value))}
        aria-label="Replay timeline"
      />

      {current && (
        <div className="mono" style={{ padding: '8px 10px', borderRadius: 6, background: 'var(--ds-surface, #11161D)', fontSize: 12 }}>
          <div>
            Event {safeIdx + 1} / {filtered.length} · #{current.id} · {workspaceTime(current.timestamp)}
            {stepTiming && stepTiming.rawDeltaMs !== null && (
              <span style={{ color: 'var(--ds-text-muted)', marginLeft: 8 }}>
                · Next +{(stepTiming.rawDeltaMs / 1000).toFixed(2)}s{stepTiming.idleSkipped ? ' (idle capped)' : ''}
              </span>
            )}
          </div>
          <div style={{ color: 'var(--ds-info, #38BDF8)', marginTop: 2 }}>{sanitizeTelemetryText(current.event_type)}</div>
        </div>
      )}
    </section>
  );
};
