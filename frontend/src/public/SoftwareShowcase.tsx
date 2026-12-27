import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  Activity,
  Check,
  ChevronRight,
  Copy,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { MOTION_EASING, MOTION_SPRING, MOTION_TIMING } from './motionTokens';
import { SYNTHETIC_SESSIONS, type SyntheticSession } from './v4Data';

function AnimatedNumber({ value, decimals = 0, suffix = '' }: { value: number; decimals?: number; suffix?: string }) {
  const reduced = useReducedMotion();
  const [display, setDisplay] = useState(value);
  const prevRef = useRef(value);

  useEffect(() => {
    const from = prevRef.current;
    prevRef.current = value;
    if (reduced || from === value) {
      setDisplay(value);
      return;
    }
    const start = performance.now();
    const duration = MOTION_TIMING.panelMs;
    let raf = 0;
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setDisplay(from + (value - from) * eased);
      if (t < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [value, reduced]);

  return <>{display.toFixed(decimals)}{suffix}</>;
}

export const SoftwareShowcase: React.FC = () => {
  const reduced = useReducedMotion();
  const [selectedSessionId, setSelectedSessionId] = useState<string>(SYNTHETIC_SESSIONS[0].id);
  const session: SyntheticSession = useMemo(
    () => SYNTHETIC_SESSIONS.find((s) => s.id === selectedSessionId) ?? SYNTHETIC_SESSIONS[0],
    [selectedSessionId],
  );

  const [activeIndex, setActiveIndex] = useState<number>(0);
  const [playing, setPlaying] = useState<boolean>(false);
  const [speed, setSpeed] = useState<1 | 2>(1);
  const [detailTab, setDetailTab] = useState<'rules' | 'mitre' | 'ai' | 'history'>('rules');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [hoverMarker, setHoverMarker] = useState<number | null>(null);

  const safeIndex = Math.min(activeIndex, Math.max(0, session.events.length - 1));
  const currentEvent = session.events[safeIndex];
  const totalMs = session.durationSec * 1000;
  const elapsedSec = currentEvent ? (currentEvent.offsetMs / 1000).toFixed(1) : '0.0';
  const isComplete = safeIndex >= session.events.length - 1 && !playing && safeIndex > 0;

  const selectSession = (id: string) => {
    setSelectedSessionId(id);
    setActiveIndex(0);
    setPlaying(false);
    setHoverMarker(null);
  };

  const copyValue = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(key);
    window.setTimeout(() => setCopiedId((cur) => (cur === key ? null : cur)), 1600);
  };

  useEffect(() => {
    if (!playing || safeIndex >= session.events.length - 1) return;
    const current = session.events[safeIndex];
    const next = session.events[safeIndex + 1];
    const rawDelta = Math.max(400, next.offsetMs - current.offsetMs);
    const delayMs = Math.max(250, Math.min(rawDelta, 2200) / speed);

    const timer = window.setTimeout(() => {
      const nextIdx = Math.min(session.events.length - 1, safeIndex + 1);
      setActiveIndex(nextIdx);
      if (nextIdx >= session.events.length - 1) {
        setPlaying(false);
      }
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [playing, safeIndex, session.events, speed]);

  const terminalHistory = session.events
    .slice(0, safeIndex + 1)
    .map((e) => e.terminalLine)
    .filter((line): line is string => Boolean(line));

  // Build SVG sparkline path from cumulative event density across session duration
  const sparkPoints = useMemo(() => {
    const w = 240;
    const h = 38;
    const pts = session.events.map((ev, i) => {
      const x = totalMs > 0 ? 8 + (ev.offsetMs / totalMs) * (w - 16) : 8;
      const weight = ev.category === 'command' ? 0.88 : ev.category === 'auth' ? 0.58 : 0.25;
      const y = h - 6 - weight * (h - 14);
      return { x, y, i, ev };
    });
    const d = pts.map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
    return { w, h, pts, d };
  }, [session.events, totalMs]);

  return (
    <div className="hn-showcase">
      <div className="hn-showcase-topbar">
        <div className="hn-showcase-title">
          <Terminal size={15} aria-hidden="true" />
          <span>HONEYNET // INVESTIGATION WORKSPACE</span>
        </div>
        <div className="hn-showcase-badge">SYNTHETIC DEMONSTRATION — NO LIVE DATA</div>
      </div>

      <div className="hn-showcase-grid">
        {/* Left Column: Session Explorer */}
        <aside className="hn-showcase-pane" aria-label="Synthetic session explorer">
          <div className="hn-pane-head">
            <span>SESSION EXPLORER</span>
            <span>{SYNTHETIC_SESSIONS.length} SAMPLES</span>
          </div>
          <div className="hn-session-list" role="group" aria-label="Sample sessions">
            {SYNTHETIC_SESSIONS.map((s) => {
              const active = s.id === session.id;
              return (
                <button
                  key={s.id}
                  type="button"
                  className={`hn-session-btn ${active ? 'is-active' : ''}`}
                  aria-pressed={active}
                  onClick={() => selectSession(s.id)}
                >
                  <div className="hn-session-btn-top">
                    <span className="hn-mono">{s.id}</span>
                    <span className={`hn-class-tag class-${s.classification.toLowerCase()}`}>
                      {s.classification}
                    </span>
                  </div>
                  <div className="hn-session-btn-meta">
                    <span>{s.protocol} · {s.sourceIp}</span>
                    <span>{s.durationSec}s · {s.modelScore.toFixed(2)}</span>
                  </div>
                </button>
              );
            })}
          </div>

          <dl className="hn-session-facts">
            <div>
              <dt>Session</dt>
              <dd className="hn-mono hn-fact-copy">
                <span>{session.id}</span>
                <button
                  type="button"
                  className="hn-copy-mini"
                  aria-label="Copy session ID"
                  onClick={() => copyValue('session', session.id)}
                >
                  {copiedId === 'session' ? <Check size={12} /> : <Copy size={12} />}
                </button>
              </dd>
            </div>
            <div><dt>Protocol</dt><dd className="hn-mono">{session.protocol}</dd></div>
            <div><dt>Duration</dt><dd className="hn-mono"><AnimatedNumber value={session.durationSec} suffix=" seconds" /></dd></div>
            <div><dt>Observed source</dt><dd className="hn-mono">{session.sourceIp}</dd></div>
            <div><dt>Classification</dt><dd className="hn-mono">{session.classification}</dd></div>
            <div><dt>Model score</dt><dd className="hn-mono"><AnimatedNumber value={session.modelScore} decimals={2} /> (uncalibrated)</dd></div>
          </dl>

          {/* Activity Sparkline */}
          <div className="hn-spark-box">
            <div className="hn-spark-head hn-mono">
              <span>ACTIVITY INTENSITY</span>
              {hoverMarker !== null && sparkPoints.pts[hoverMarker] ? (
                <span className="hn-amber-val">#{sparkPoints.pts[hoverMarker].ev.eventId}</span>
              ) : (
                <span>{session.events.length} pts</span>
              )}
            </div>
            <svg viewBox={`0 0 ${sparkPoints.w} ${sparkPoints.h}`} className="hn-spark-svg" aria-label="Session activity curve">
              <motion.path
                key={session.id}
                d={sparkPoints.d}
                fill="none"
                stroke="#FF9D00"
                strokeWidth="1.6"
                initial={reduced ? false : { pathLength: 0 }}
                animate={{ pathLength: 1 }}
                transition={{ duration: reduced ? 0 : MOTION_TIMING.contentRevealMs / 1000, ease: MOTION_EASING.entrance }}
              />
              {sparkPoints.pts.map(({ x, y, i, ev }) => (
                <circle
                  key={ev.id}
                  cx={x}
                  cy={y}
                  r={i === safeIndex || hoverMarker === i ? 4 : 2.5}
                  fill={i === safeIndex ? '#FFBE55' : '#45D9E8'}
                  className="hn-spark-dot"
                  onMouseEnter={() => setHoverMarker(i)}
                  onMouseLeave={() => setHoverMarker(null)}
                  onClick={() => { setPlaying(false); setActiveIndex(i); }}
                />
              ))}
            </svg>
          </div>
        </aside>

        {/* Center Column: Terminal Replay + Event Timeline */}
        <div className="hn-showcase-center">
          <div className="hn-pane-head">
            <span>TERMINAL REPLAY · {session.id}</span>
            <span className="hn-mono">
              {elapsedSec}s / {session.durationSec.toFixed(1)}s
              {isComplete ? ' · COMPLETE' : ''}
            </span>
          </div>

          <div className="hn-terminal" role="region" aria-label="Synthetic terminal replay output">
            {terminalHistory.map((line, i) => (
              <pre key={`${session.id}-${i}`} className="hn-terminal-line">
                {line}
                {i === terminalHistory.length - 1 && <span className="hn-term-cursor" aria-hidden="true" />}
              </pre>
            ))}
          </div>

          <div className="hn-replay-bar">
            <div className="hn-replay-controls">
              <button
                type="button"
                className="hn-ctrl-btn primary"
                onClick={() => {
                  if (safeIndex >= session.events.length - 1 && !playing) {
                    setActiveIndex(0);
                  }
                  setPlaying((p) => !p);
                }}
              >
                <AnimatePresence mode="wait" initial={false}>
                  <motion.span
                    key={playing ? 'pause' : 'play'}
                    initial={reduced ? false : { scale: 0.75, opacity: 0 }}
                    animate={{ scale: 1, opacity: 1 }}
                    exit={reduced ? undefined : { scale: 0.75, opacity: 0 }}
                    transition={{ duration: MOTION_TIMING.instantMs / 1000 }}
                    style={{ display: 'inline-flex' }}
                  >
                    {playing ? <Pause size={14} aria-hidden="true" /> : <Play size={14} aria-hidden="true" />}
                  </motion.span>
                </AnimatePresence>
                <span>{playing ? 'Pause' : safeIndex >= session.events.length - 1 ? 'Replay' : 'Play'}</span>
              </button>
              <button
                type="button"
                className="hn-ctrl-btn"
                onClick={() => {
                  setPlaying(false);
                  setActiveIndex(0);
                }}
                aria-label="Reset replay"
              >
                <RotateCcw size={14} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="hn-ctrl-btn"
                onClick={() => setSpeed((s) => (s === 1 ? 2 : 1))}
                aria-label="Toggle playback speed"
              >
                <span>{speed}x</span>
              </button>
            </div>
            <div className="hn-seek-wrap">
              <label htmlFor="hn-replay-seek" className="sr-only">Replay timeline position</label>
              <input
                id="hn-replay-seek"
                type="range"
                min={0}
                max={Math.max(0, session.events.length - 1)}
                value={safeIndex}
                onChange={(e) => {
                  setPlaying(false);
                  setActiveIndex(Number(e.target.value));
                }}
              />
              <span className="hn-mono hn-seek-pct">
                {totalMs > 0 ? Math.round((currentEvent.offsetMs / totalMs) * 100) : 100}%
              </span>
            </div>
          </div>

          <div className="hn-pane-head" style={{ borderTop: '1px solid var(--hn-border)' }}>
            <span>EVENT TIMELINE</span>
            <span>{session.events.length} EVENTS</span>
          </div>
          <ol className="hn-timeline-list" aria-label="Session event timeline">
            {session.events.map((ev, idx) => {
              const selected = idx === safeIndex;
              return (
                <li key={ev.id}>
                  <button
                    type="button"
                    className={`hn-timeline-row ${selected ? 'is-selected' : ''}`}
                    aria-pressed={selected}
                    onClick={() => {
                      setPlaying(false);
                      setActiveIndex(idx);
                    }}
                  >
                    <span className="hn-mono hn-ev-id">#{ev.eventId}</span>
                    <span className="hn-mono hn-ev-time">{ev.timestamp}</span>
                    <span className="hn-ev-summary">{ev.summary}</span>
                    <ChevronRight size={14} aria-hidden="true" />
                  </button>
                </li>
              );
            })}
          </ol>
        </div>

        {/* Right Column: Classification, Rules, ATT&CK, AI & Historical */}
        <aside className="hn-showcase-pane" aria-label="Investigation analysis">
          <div className="hn-detail-tabs" role="tablist" aria-label="Analysis sections">
            {([
              ['rules', 'Rules'],
              ['mitre', 'ATT&CK'],
              ['ai', 'AI Review'],
              ['history', 'History'],
            ] as const).map(([key, label]) => {
              const active = detailTab === key;
              return (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  className={`hn-tab-btn ${active ? 'is-active' : ''}`}
                  onClick={() => setDetailTab(key)}
                >
                  <span>{label}</span>
                  {active && (
                    <motion.span
                      layoutId="hn-showcase-tab"
                      className="hn-tab-indicator"
                      transition={reduced ? { duration: 0 } : MOTION_SPRING}
                    />
                  )}
                </button>
              );
            })}
          </div>

          <div className="hn-analysis-body">
            <div className="hn-selected-evidence">
              <div className="hn-ev-kicker-row">
                <div className="hn-ev-kicker">
                  <Activity size={13} aria-hidden="true" />
                  <span>SELECTED EVIDENCE · #{currentEvent.eventId}</span>
                </div>
                <button
                  type="button"
                  className="hn-copy-mini"
                  aria-label="Copy selected evidence"
                  onClick={() => copyValue('ev', currentEvent.evidence)}
                >
                  {copiedId === 'ev' ? <Check size={12} /> : <Copy size={12} />}
                  <span>{copiedId === 'ev' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <code className="hn-mono">{currentEvent.evidence}</code>
            </div>

            <AnimatePresence mode="wait" initial={false}>
              <motion.div
                key={`${session.id}-${detailTab}`}
                initial={reduced ? false : { opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={reduced ? undefined : { opacity: 0 }}
                transition={{ duration: reduced ? 0 : MOTION_TIMING.tooltipMs / 1000 }}
              >
                {detailTab === 'rules' && (
                  <div className="hn-analysis-stack">
                    <div className="hn-ml-summary">
                      <span>ML Classification</span>
                      <strong>{session.classification} ({session.modelScore.toFixed(2)})</strong>
                      <small>Uncalibrated Random Forest tree-vote ratio; not a probability.</small>
                    </div>
                    {session.rules.length === 0 ? (
                      <p className="hn-muted-copy">No deterministic detection rules triggered for this session.</p>
                    ) : (
                      session.rules.map((r) => (
                        <div key={r.id} className="hn-rule-item">
                          <div className="hn-rule-top">
                            <span className="hn-mono">{r.id} · {r.name}</span>
                            <span className={`hn-sev sev-${r.severity.toLowerCase()}`}>{r.severity}</span>
                          </div>
                          <p>{r.detail}</p>
                        </div>
                      ))
                    )}
                  </div>
                )}

                {detailTab === 'mitre' && (
                  <div className="hn-analysis-stack">
                    {session.mitre.length === 0 ? (
                      <p className="hn-muted-copy">No MITRE ATT&amp;CK technique candidates mapped.</p>
                    ) : (
                      session.mitre.map((m) => (
                        <div key={m.techniqueId} className="hn-rule-item">
                          <div className="hn-rule-top">
                            <span className="hn-mono">{m.techniqueId}</span>
                            <span className="hn-tactic">{m.tactic}</span>
                          </div>
                          <p>{m.name}</p>
                          <button
                            type="button"
                            className="hn-cite-btn"
                            onClick={() => {
                              const targetIdx = session.events.findIndex((e) => e.eventId === m.evidenceEventId);
                              if (targetIdx >= 0) {
                                setPlaying(false);
                                setActiveIndex(targetIdx);
                              }
                            }}
                          >
                            Jump to evidence #{m.evidenceEventId}
                          </button>
                        </div>
                      ))
                    )}
                  </div>
                )}

                {detailTab === 'ai' && (
                  <div className="hn-analysis-stack">
                    <div className="hn-rule-item">
                      <div className="hn-rule-top">
                        <span>LOCAL AI ADVISORY</span>
                        <span className="hn-tactic">Qwen3.5:9b</span>
                      </div>
                      <p>{session.aiExplanation.summary}</p>
                      <ul className="hn-reason-list">
                        {session.aiExplanation.reasoning.map((r, i) => <li key={i}>{r}</li>)}
                      </ul>
                    </div>
                    <div className="hn-uncertainty-box">
                      <ShieldAlert size={14} aria-hidden="true" />
                      <span>{session.aiExplanation.uncertainty}</span>
                    </div>
                  </div>
                )}

                {detailTab === 'history' && (
                  <div className="hn-analysis-stack">
                    <p className="hn-muted-copy">
                      Behavioral similarity compares normalized command categories, ATT&amp;CK candidates, and timing — never IP equality.
                    </p>
                    {session.historicalMatches.length === 0 ? (
                      <p className="hn-muted-copy">Insufficient behavioral evidence for historical correlation.</p>
                    ) : (
                      session.historicalMatches.map((hm) => (
                        <div key={hm.sessionId} className="hn-rule-item">
                          <div className="hn-rule-top">
                            <span className="hn-mono">{hm.sessionId}</span>
                            <span className="hn-amber-val">{hm.similarity}/100</span>
                          </div>
                          <p>{hm.sharedBehaviors}</p>
                          <small className="hn-mono">{hm.date}</small>
                        </div>
                      ))
                    )}
                  </div>
                )}
              </motion.div>
            </AnimatePresence>
          </div>
        </aside>
      </div>
    </div>
  );
};
