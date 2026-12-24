import React, { useEffect, useMemo, useRef, useState } from 'react';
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
  formatUtcTimestamp,
  sanitizeTelemetryText,
} from './tableUtils';
import type { LiveEvent, SessionDetail, SessionRecord } from './types';

export type CenterViewTab = 'terminal' | 'timeline' | 'topology';

interface SessionTerminalViewerProps {
  sessionDetail: SessionDetail | null;
  sessions: SessionRecord[];
  globalEvents: LiveEvent[];
  onSelectSession: (sessionId: string) => void;
  activeTab: CenterViewTab;
  onChangeTab: (tab: CenterViewTab) => void;
  highlightedEventId: number | null;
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

export const SessionTerminalViewer: React.FC<SessionTerminalViewerProps> = ({
  sessionDetail,
  sessions,
  globalEvents,
  onSelectSession,
  activeTab,
  onChangeTab,
  highlightedEventId,
  onClearHighlight,
  centerExpanded,
  onToggleExpand,
  loading,
  syncError,
  className = '',
}) => {
  const reduced = useReducedMotion();
  const scrollRef = useRef<HTMLDivElement>(null);
  const pinnedBottomRef = useRef<boolean>(true);
  const prevCountRef = useRef<number>(0);
  const prevSessionRef = useRef<string | null>(null);
  const [newEntryCount, setNewEntryCount] = useState<number>(0);

  const sessionId = sessionDetail?.session.session_id ?? null;

  const orderedEvents = useMemo(() => {
    const raw = sessionDetail?.events ?? [];
    return [...raw].sort((a, b) => {
      const tsCmp = (a.timestamp ?? '').localeCompare(b.timestamp ?? '');
      return tsCmp !== 0 ? tsCmp : a.id - b.id;
    });
  }, [sessionDetail?.events]);

  // Reset scroll state on session switch
  useEffect(() => {
    if (prevSessionRef.current !== sessionId) {
      prevSessionRef.current = sessionId;
      prevCountRef.current = orderedEvents.length;
      pinnedBottomRef.current = true;
      setNewEntryCount(0);
      requestAnimationFrame(() => {
        if (scrollRef.current) {
          scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
        }
      });
      return;
    }

    if (orderedEvents.length > prevCountRef.current) {
      const delta = orderedEvents.length - prevCountRef.current;
      prevCountRef.current = orderedEvents.length;
      if (pinnedBottomRef.current && scrollRef.current) {
        scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
      } else {
        setNewEntryCount((n) => n + delta);
      }
    } else {
      prevCountRef.current = orderedEvents.length;
    }
  }, [sessionId, orderedEvents.length]);

  // Scroll to highlighted evidence entry when triggered from ATT&CK panel
  useEffect(() => {
    if (highlightedEventId === null || activeTab !== 'terminal') return;
    const target = scrollRef.current?.querySelector<HTMLElement>(
      `[data-event-id="${highlightedEventId}"]`
    );
    if (target) {
      pinnedBottomRef.current = false;
      target.scrollIntoView({
        block: 'center',
        behavior: reduced ? 'auto' : 'smooth',
      });
    }
  }, [highlightedEventId, activeTab, reduced, orderedEvents.length]);

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    const nearBottom = distanceFromBottom <= 48;
    pinnedBottomRef.current = nearBottom;
    if (nearBottom && newEntryCount > 0) {
      setNewEntryCount(0);
    }
  };

  const jumpToLatest = () => {
    const el = scrollRef.current;
    if (!el) return;
    pinnedBottomRef.current = true;
    setNewEntryCount(0);
    el.scrollTo({
      top: el.scrollHeight,
      behavior: reduced ? 'auto' : 'smooth',
    });
  };

  return (
    <section className={`tw-pane ${className}`.trim()} aria-label="Primary investigation area">
      <div className="tw-pane-head">
        <div className="tw-center-tabs" role="tablist" aria-label="Investigation view">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'terminal'}
            className={`tw-center-tab ${activeTab === 'terminal' ? 'active' : ''}`}
            onClick={() => onChangeTab('terminal')}
          >
            <Terminal size={13} />
            <span>Terminal</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'timeline'}
            className={`tw-center-tab ${activeTab === 'timeline' ? 'active' : ''}`}
            onClick={() => onChangeTab('timeline')}
          >
            <Clock size={13} />
            <span>Timeline</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'topology'}
            className={`tw-center-tab ${activeTab === 'topology' ? 'active' : ''}`}
            onClick={() => onChangeTab('topology')}
          >
            <Network size={13} />
            <span>Topology</span>
          </button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {highlightedEventId !== null && (
            <button
              type="button"
              className="tw-icon-btn"
              onClick={onClearHighlight}
              title="Clear evidence highlight"
            >
              Clear #{highlightedEventId}
            </button>
          )}
          <span className="tw-pane-count">
            {sessionDetail ? `${orderedEvents.length} events` : `${sessions.length} sessions`}
          </span>
        </div>
      </div>

      {activeTab === 'topology' ? (
        <div style={{ flex: 1, minHeight: 480 }}>
          <CyberCoreVisualizer
            sessions={sessions}
            events={globalEvents}
            selectedSessionId={sessionId}
            onSelectSession={onSelectSession}
            isExpanded={centerExpanded}
            onToggleExpand={onToggleExpand}
            minHeight={480}
          />
        </div>
      ) : !sessionDetail ? (
        <div className="tw-empty">
          <Terminal size={28} style={{ opacity: 0.45 }} />
          <p className="tw-empty-title">
            {loading ? 'Loading sessions…' : syncError ? 'Telemetry snapshot unavailable' : 'No session selected'}
          </p>
          <p className="tw-empty-sub">
            Select a session to investigate recorded activity, security findings and supporting evidence.
          </p>
        </div>
      ) : activeTab === 'terminal' ? (
        <div className="tw-terminal-wrap">
          <div className="tw-policy-note" role="note">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Info size={13} style={{ flexShrink: 0, color: 'var(--ds-info, #38BDF8)' }} />
              Read-only Cowrie event record viewer. Raw command payloads, shell output, and credentials are excluded by backend policy.
            </span>
          </div>

          <div
            ref={scrollRef}
            className="tw-terminal-scroll"
            onScroll={handleScroll}
            role="log"
            aria-label="Session telemetry log"
          >
            {orderedEvents.length === 0 ? (
              <div className="tw-empty" style={{ minHeight: 280 }}>
                <p className="tw-empty-title">No retained events for this session</p>
                <p className="tw-empty-sub">The session record exists, but no event rows were returned.</p>
              </div>
            ) : (
              orderedEvents.map((ev, idx) => {
                const cat = categoryClass(ev.event_type);
                const isHighlighted = highlightedEventId === ev.id;
                const safeType = sanitizeTelemetryText(ev.event_type, 'unknown');
                const safeIp = sanitizeTelemetryText(ev.source_ip, '—');
                const safeSensor = sanitizeTelemetryText(ev.sensor, '—');
                return (
                  <div
                    key={ev.id}
                    data-event-id={ev.id}
                    className={`tw-term-row ${cat} ${isHighlighted ? 'highlighted' : ''}`}
                  >
                    <span className="tw-term-ln">{String(idx + 1).padStart(3, '0')}</span>
                    <span className="tw-term-id">#{ev.id}</span>
                    <span className="tw-term-ts">{formatUtcTimestamp(ev.timestamp)}</span>
                    <span className={`tw-term-type ${cat}`}>{safeType}</span>
                    <span className="tw-term-meta">
                      {safeIp}:{ev.source_port ?? '—'} · {safeSensor}
                    </span>
                  </div>
                );
              })
            )}
          </div>

          {newEntryCount > 0 && (
            <button type="button" className="tw-scroll-banner" onClick={jumpToLatest}>
              <ArrowDown size={13} />
              <span>{newEntryCount} new {newEntryCount === 1 ? 'entry' : 'entries'} — Return to latest</span>
            </button>
          )}
        </div>
      ) : (
        <div className="tw-timeline-scroll" aria-label="Session event timeline">
          {orderedEvents.length === 0 ? (
            <div className="tw-empty" style={{ minHeight: 280 }}>
              <p className="tw-empty-title">No timeline events recorded</p>
            </div>
          ) : (
            <div className="tw-timeline-list">
              {orderedEvents.map((ev) => {
                const cat = categoryClass(ev.event_type);
                const badge = eventTypeToBadge(ev.event_type);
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
                          {sanitizeTelemetryText(ev.event_type, 'unknown')}
                        </strong>
                        <span style={{ fontSize: 11, color: 'var(--ds-text-muted, #7C8DA3)' }}>
                          {badge.category}
                        </span>
                      </span>
                      <span className="tw-term-ts">{formatUtcTimestamp(ev.timestamp)}</span>
                    </summary>
                    <div className="tw-tl-meta mono">
                      <div>Event ID: {sanitizeTelemetryText(ev.event_id, '—')}</div>
                      <div>Source: {sanitizeTelemetryText(ev.source_ip, '—')}:{ev.source_port ?? '—'}</div>
                      <div>Sensor: {sanitizeTelemetryText(ev.sensor, '—')}</div>
                      <div>Ingested: {formatUtcTimestamp(ev.created_at)}</div>
                    </div>
                  </details>
                );
              })}
            </div>
          )}
        </div>
      )}
    </section>
  );
};
