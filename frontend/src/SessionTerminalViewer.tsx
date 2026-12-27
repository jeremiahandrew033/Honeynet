import React, { useLayoutEffect, useRef, useState } from 'react';
import {
  ArrowDown,
  Clock,
  Info,
  Network,
  Terminal,
} from 'lucide-react';
import { useReducedMotion } from 'motion/react';
import { CyberCoreVisualizer } from './CyberCoreVisualizer';
import {
  eventTypeToBadge,
  sanitizeTelemetryText,
} from './tableUtils';
import { useArrivalHighlights } from './useTelemetryMotion';
import { DETAIL_LIMIT, FEED_LIMIT, mergeEvents, workspaceTime } from './sessionTelemetry';
import type { LiveEvent, SessionDetail, SessionRecord } from './types';

export type CenterViewTab = 'terminal' | 'timeline' | 'topology';

interface SessionTerminalViewerProps {
  sessionDetail: SessionDetail | null;
  sessions: SessionRecord[];
  globalEvents: LiveEvent[];
  onSelectSession: (sessionId: string) => void;
  activeTab: CenterViewTab;
  onChangeTab: (tab: CenterViewTab) => void;
  evidence: { id: number | null } | null;
  onClearHighlight: () => void;
  centerExpanded: boolean;
  onToggleExpand: () => void;
  loading: boolean;
  syncError: boolean;
  className?: string;
}

function categoryClass(eventType: string): 'cat-high' | 'cat-medium' | 'cat-low' | 'cat-neutral' {
  const { variant } = eventTypeToBadge(eventType);
  if (variant === 'high' || variant === 'critical') return 'cat-high';
  if (variant === 'medium') return 'cat-medium';
  if (variant === 'low' || variant === 'active') return 'cat-low';
  return 'cat-neutral';
}

const RecordRow = React.memo(function RecordRow({ event, highlighted }: {
  event: LiveEvent;
  highlighted: boolean;
}) {
  const type = sanitizeTelemetryText(event.event_type, 'unknown');
  const category = categoryClass(type);
  const time = workspaceTime(event.timestamp);
  return (
    <div
      tabIndex={-1}
      data-event-id={event.id}
      className={`tw-term-row ${category} ${highlighted ? 'highlighted' : ''}`}
    >
      <span className="tw-term-id">#{event.id}</span>
      <time className="tw-term-ts" title={time}>{time.replace(' UTC', '')}</time>
      <span className={`tw-term-type ${category}`}>{type}</span>
      <span className="tw-term-meta">
        {sanitizeTelemetryText(event.source_ip)}:{event.source_port ?? '—'} · {sanitizeTelemetryText(event.sensor)}
      </span>
    </div>
  );
});

export const SessionTerminalViewer: React.FC<SessionTerminalViewerProps> = ({
  sessionDetail,
  sessions,
  globalEvents,
  onSelectSession,
  activeTab,
  onChangeTab,
  evidence,
  onClearHighlight,
  centerExpanded,
  onToggleExpand,
  loading,
  syncError,
  className = '',
}) => {
  const reduced = useReducedMotion();
  const scrollRef = useRef<HTMLDivElement>(null);
  const following = useRef(true);
  const returnPoint = useRef<{ top: number; following: boolean } | null>(null);
  const [unread, setUnread] = useState(false);
  const sessionId = sessionDetail?.session.session_id ?? null;
  const initial = sessionDetail?.events;
  const highlightedEventId = evidence?.id ?? null;
  // The parent keys this component by session ID, isolating all local history.
  const [orderedEvents, setEvents] = useState(() =>
    sessionId ? mergeEvents(sessionId, initial ?? [], globalEvents) : []
  );
  useLayoutEffect(() => {
    if (!sessionId) return;
    setEvents(previous => mergeEvents(sessionId, initial ?? [], globalEvents, previous));
  }, [sessionId, initial, globalEvents]);

  useArrivalHighlights(scrollRef, orderedEvents, activeTab === 'terminal' && !evidence, sessionId !== null);
  const previousEvents = useRef(orderedEvents);
  const hasEvidence = highlightedEventId !== null && orderedEvents.some(row => row.id === highlightedEventId);
  const partial = (initial?.length ?? 0) >= DETAIL_LIMIT || orderedEvents.length >= FEED_LIMIT;

  useLayoutEffect(() => {
    const el = scrollRef.current;
    const changed = orderedEvents !== previousEvents.current;
    previousEvents.current = orderedEvents;
    if (el && following.current && el.clientHeight) {
      el.scrollTop = el.scrollHeight;
      setUnread(false);
    } else if (changed) {
      setUnread(true);
    }
  }, [orderedEvents, activeTab, className]);

  // Follow the bottom after a resize or when a hidden mobile pane reopens.
  useLayoutEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      if (el.clientHeight && following.current) el.scrollTop = el.scrollHeight;
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [sessionId]);

  // Respond to a deliberate evidence selection, never to a background poll.
  useLayoutEffect(() => {
    const el = scrollRef.current;
    if (!el || !evidence || evidence.id === null) return;
    // The inspector may have scrolled the outer workspace on a phone.
    // Reveal the log and return control even when the evidence is unavailable.
    el.closest('.tw-workbench')?.scrollIntoView({ block: 'nearest', behavior: 'instant' });
    returnPoint.current ??= { top: el.scrollTop, following: following.current };
    following.current = false;
    const target = el.querySelector<HTMLElement>(`[data-event-id="${evidence.id}"]`);
    if (target) {
      target.focus({ preventScroll: true });
      // Keep the workspace header and mobile navigation in place.
      const row = target.getBoundingClientRect();
      const pane = el.getBoundingClientRect();
      el.scrollTo({
        top: el.scrollTop + row.top - pane.top + (row.height - pane.height) / 2,
        behavior: reduced ? 'auto' : 'smooth',
      });
    }
  }, [evidence, reduced]);

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el || !el.clientHeight || evidence) return;
    following.current = el.scrollHeight - el.scrollTop - el.clientHeight <= 8;
    if (following.current) setUnread(false);
  };

  const restorePosition = (latest: boolean) => {
    const el = scrollRef.current;
    if (!el) return;
    const saved = returnPoint.current;
    following.current = latest || !saved || saved.following;
    if (following.current) setUnread(false);
    returnPoint.current = null;
    onClearHighlight();
    el.scrollTop = following.current ? el.scrollHeight : saved?.top ?? 0;
    el.focus({ preventScroll: true });
  };

  return (
    <section className={`tw-pane tw-investigation ${className}`.trim()} aria-label="Primary investigation area">
      <div className="tw-pane-head">
        <div className="tw-center-tabs" role="group" aria-label="Investigation view">
          <button
            type="button"
            aria-pressed={activeTab === 'terminal'}
            className={`tw-center-tab ${activeTab === 'terminal' ? 'active' : ''}`}
            onClick={() => onChangeTab('terminal')}
          >
            <Terminal size={13} />
            <span>Terminal</span>
          </button>
          <button
            type="button"
            aria-pressed={activeTab === 'timeline'}
            className={`tw-center-tab ${activeTab === 'timeline' ? 'active' : ''}`}
            onClick={() => onChangeTab('timeline')}
          >
            <Clock size={13} />
            <span>Timeline</span>
          </button>
          <button
            type="button"
            aria-pressed={activeTab === 'topology'}
            className={`tw-center-tab ${activeTab === 'topology' ? 'active' : ''}`}
            onClick={() => onChangeTab('topology')}
          >
            <Network size={13} />
            <span>Topology</span>
          </button>
        </div>

        <span className="tw-pane-count">
          {sessionDetail && activeTab !== 'topology' ? `${orderedEvents.length} events` : `${sessions.length} sessions`}
        </span>
      </div>

      {activeTab === 'topology' && (
        <div style={{ flex: 1, minHeight: 0 }}>
          <CyberCoreVisualizer
            sessions={sessions}
            events={globalEvents}
            selectedSessionId={sessionId}
            onSelectSession={onSelectSession}
            isExpanded={centerExpanded}
            onToggleExpand={onToggleExpand}
            minHeight={260}
          />
        </div>
      )}
      {activeTab !== 'topology' && !sessionDetail && (
        <div className="tw-empty">
          <Terminal size={28} style={{ opacity: 0.45 }} />
          <p className="tw-empty-title">
            {loading ? 'Loading sessions…' : syncError ? 'Telemetry snapshot unavailable' : 'No session selected'}
          </p>
          <p className="tw-empty-sub">
            Select a session to investigate recorded activity, security findings and supporting evidence.
          </p>
        </div>
      )}
      {sessionDetail && (
        <div className="tw-terminal-wrap" hidden={activeTab !== 'terminal'}>
          <div className="tw-policy-note" role="note">
            <Info size={13} aria-hidden="true" />
            <span>Read-only · UTC · Commands, output and credentials withheld</span>
          </div>
          {orderedEvents.length > 0 &&
            sessionDetail.session.login_attempts === 0 &&
            sessionDetail.session.commands_count === 0 &&
            sessionDetail.session.downloads_count === 0 &&
            !orderedEvents.some((ev) => ev.event_type.startsWith('cowrie.login.') || ev.event_type.startsWith('cowrie.command.')) && (
              <div className="tw-sparse-summary" role="status">
                <strong>
                  {sessionDetail.session.end_time
                    ? 'Connection established and closed.'
                    : 'Connection established.'}
                </strong>{' '}
                <span>No authentication or command activity was recorded.</span>
                <span className="mono tw-sparse-meta">
                  {orderedEvents.length} {orderedEvents.length === 1 ? 'event' : 'events'} · {sessionDetail.session.duration_sec.toFixed(1)}s
                </span>
              </div>
            )}
          {evidence && (
            <div className="tw-evidence-nav">
              <span role="status">{hasEvidence ? `Evidence #${highlightedEventId}` : `#${highlightedEventId} is outside the loaded records`}</span>
              <button type="button" className="tw-icon-btn" onClick={() => restorePosition(false)}>
                Return to previous position
              </button>
            </div>
          )}
          <div
            ref={scrollRef}
            className="tw-terminal-scroll"
            onScroll={handleScroll}
            tabIndex={0}
            role="log"
            aria-label="Session telemetry log"
          >
            {orderedEvents.length === 0 ? (
              <div className="tw-empty" style={{ minHeight: 280 }}>
                <p className="tw-empty-title">No retained events for this session</p>
                <p className="tw-empty-sub">The session record exists, but no event rows were returned.</p>
              </div>
            ) : (
              orderedEvents.map(ev => (
                <RecordRow
                  key={ev.id}
                  event={ev}
                  highlighted={highlightedEventId === ev.id}
                />
              ))
            )}
          </div>
          {unread && (
            <button type="button" className="tw-scroll-banner" onClick={() => restorePosition(true)}>
              <ArrowDown size={13} />
              <span>New activity · Return to latest</span>
            </button>
          )}
        </div>
      )}
      {sessionDetail && activeTab === 'timeline' && (
        <div className="tw-timeline-scroll" aria-label="Session event timeline">
          {orderedEvents.length === 0 ? (
            <div className="tw-empty" style={{ minHeight: 280 }}>
              <p className="tw-empty-title">No timeline events recorded</p>
            </div>
          ) : (
            <div className="tw-timeline-list">
              {orderedEvents.map((ev) => {
                const type = sanitizeTelemetryText(ev.event_type, 'unknown');
                const cat = categoryClass(type);
                const badge = eventTypeToBadge(type);
                const isHighlighted = highlightedEventId === ev.id;
                return (
                  <details
                    key={ev.id}
                    className={`tw-tl-item ${isHighlighted ? 'highlighted' : ''}`}
                    open={isHighlighted || undefined}
                  >
                    <summary className="tw-tl-summary">
                      <span className={`tw-tl-dot ${cat}`} aria-hidden="true" />
                      <span className="tw-tl-left">
                        <span className="tw-term-id">#{ev.id}</span>
                        <strong className={`mono tw-term-type ${cat}`}>
                          {type}
                        </strong>
                        <span style={{ fontSize: 11, color: 'var(--ds-text-muted, #7C8DA3)' }}>
                          {badge.category}
                        </span>
                      </span>
                      <span className="tw-term-ts">{workspaceTime(ev.timestamp)}</span>
                    </summary>
                    <div className="tw-tl-meta mono">
                      <div>Event ID: {sanitizeTelemetryText(ev.event_id, '—')}</div>
                      <div>Source: {sanitizeTelemetryText(ev.source_ip, '—')}:{ev.source_port ?? '—'}</div>
                      <div>Sensor: {sanitizeTelemetryText(ev.sensor, '—')}</div>
                      <div>Ingested: {workspaceTime(ev.created_at)}</div>
                    </div>
                  </details>
                );
              })}
            </div>
          )}
        </div>
      )}
      {partial && activeTab !== 'topology' && (
        <div className="tw-policy-note">Showing the opening records and recent feed. History may have gaps.</div>
      )}
    </section>
  );
};
