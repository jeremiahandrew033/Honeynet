import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUp, ChevronDown, ChevronRight, Pause, Play, X } from 'lucide-react';
import {
  CopyButton,
  SearchInput,
  SeverityBadge,
  TableSkeleton,
} from './TablePrimitives';
import {
  eventTypeToBadge,
  formatUtcTimestamp,
  sanitizeTelemetryText,
} from './tableUtils';
import type { LiveEvent } from './types';

interface LiveEventsViewProps {
  events: LiveEvent[];
  loading: boolean;
  lastSync: string;
  syncError: boolean;
  isLivePaused: boolean;
  onToggleLivePause: () => void;
  eventFilterType: string;
  onChangeFilterType: (val: string) => void;
  eventSearchIp: string;
  onChangeSearchIp: (val: string) => void;
  onInspectSession: (sessionId: string) => void;
}

export const LiveEventsView: React.FC<LiveEventsViewProps> = React.memo(({
  events,
  loading,
  lastSync,
  syncError,
  isLivePaused,
  onToggleLivePause,
  eventFilterType,
  onChangeFilterType,
  eventSearchIp,
  onChangeSearchIp,
  onInspectSession,
}) => {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [isPinnedTop, setIsPinnedTop] = useState(true);
  const [frozenSnapshot, setFrozenSnapshot] = useState<LiveEvent[] | null>(null);
  const [expandedIds, setExpandedIds] = useState<Set<number>>(() => new Set());
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(50);

  // Track baseline max ID so only genuinely new arrivals receive 1s highlight
  const baselineMaxIdRef = useRef<number | null>(null);
  const [highlightedIds, setHighlightedIds] = useState<Set<number>>(() => new Set());

  useEffect(() => {
    if (events.length === 0) return;
    const currentMax = events.reduce((acc, e) => (e.id > acc ? e.id : acc), 0);
    if (baselineMaxIdRef.current === null) {
      baselineMaxIdRef.current = currentMax;
      return;
    }
    if (currentMax > baselineMaxIdRef.current) {
      const prevMax = baselineMaxIdRef.current;
      baselineMaxIdRef.current = currentMax;
      const fresh = events.filter((e) => e.id > prevMax).map((e) => e.id);
      if (fresh.length > 0) {
        setHighlightedIds((old) => {
          const next = new Set(old);
          fresh.forEach((id) => next.add(id));
          return next;
        });
        const timer = window.setTimeout(() => {
          setHighlightedIds((old) => {
            const next = new Set(old);
            fresh.forEach((id) => next.delete(id));
            return next;
          });
        }, 1150);
        return () => window.clearTimeout(timer);
      }
    }
  }, [events]);

  // Freeze snapshot while analyst scrolled down or on page > 0 so incoming events never jump rows
  const shouldFreeze = !isPinnedTop || page > 0;
  useEffect(() => {
    if (!shouldFreeze) {
      setFrozenSnapshot(null);
    } else if (frozenSnapshot === null) {
      setFrozenSnapshot(events);
    }
  }, [shouldFreeze, events, frozenSnapshot]);

  const activeDataset = frozenSnapshot ?? events;
  const frozenMaxId = useMemo(
    () => (frozenSnapshot ? frozenSnapshot.reduce((m, e) => (e.id > m ? e.id : m), 0) : 0),
    [frozenSnapshot],
  );
  const pendingNewCount = useMemo(
    () => (frozenSnapshot ? events.filter((e) => e.id > frozenMaxId).length : 0),
    [events, frozenSnapshot, frozenMaxId],
  );

  const eventTypes = useMemo(
    () => Array.from(new Set(events.map((e) => e.event_type))).filter(Boolean).sort(),
    [events],
  );

  const filtered = useMemo(() => {
    const q = eventSearchIp.trim().toLowerCase();
    return activeDataset.filter((e) => {
      if (eventFilterType !== 'ALL' && e.event_type !== eventFilterType) return false;
      if (!q) return true;
      return (
        (e.source_ip || '').toLowerCase().includes(q) ||
        (e.session_id || '').toLowerCase().includes(q) ||
        String(e.source_port ?? '').includes(q)
      );
    });
  }, [activeDataset, eventFilterType, eventSearchIp]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  const visibleRows = useMemo(
    () => filtered.slice(safePage * pageSize, safePage * pageSize + pageSize),
    [filtered, safePage, pageSize],
  );

  const toggleExpand = (id: number) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    setIsPinnedTop(el.scrollTop < 24);
  };

  const jumpToLatest = () => {
    setPage(0);
    setFrozenSnapshot(null);
    setIsPinnedTop(true);
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  };

  const hasFilters = eventFilterType !== 'ALL' || eventSearchIp.trim().length > 0;
  const initialLoading = !lastSync && loading && events.length === 0;

  return (
    <div>
      <div className="soc-page-header">
        <div>
          <h1 className="soc-title">Live Sensor Monitoring</h1>
          <p className="soc-subtitle">
            Sanitized Cowrie telemetry stream · Credential fields redacted before storage
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <SeverityBadge
            label={syncError ? 'Stale snapshot' : isLivePaused ? 'Stream paused' : 'Live SSE + 8s sync'}
            variant={syncError ? 'medium' : isLivePaused ? 'neutral' : 'active'}
          />
          <button type="button" className="viewer-button" onClick={onToggleLivePause}>
            {isLivePaused ? <Play size={14} /> : <Pause size={14} />}
            <span>{isLivePaused ? 'Resume stream' : 'Pause stream'}</span>
          </button>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="soc-toolbar-card">
        <div className="soc-toolbar-row">
          <div className="soc-toolbar-controls">
            <SearchInput
              value={eventSearchIp}
              onChange={(v) => { onChangeSearchIp(v); setPage(0); }}
              placeholder="Filter loaded events by IP, port, or session…"
              ariaLabel="Filter loaded events"
            />
            <select
              className="soc-select"
              aria-label="Filter event type"
              value={eventFilterType}
              onChange={(e) => { onChangeFilterType(e.target.value); setPage(0); }}
            >
              <option value="ALL">All event types</option>
              {eventTypes.map((t) => (
                <option key={t} value={t}>{sanitizeTelemetryText(t)}</option>
              ))}
            </select>
            <select
              className="soc-select"
              aria-label="Rows per page"
              value={pageSize}
              onChange={(e) => { setPageSize(Number(e.target.value)); setPage(0); }}
            >
              <option value={50}>50 / page</option>
              <option value={100}>100 / page</option>
            </select>
          </div>

          <span className="soc-toolbar-meta">
            Showing {filtered.length === 0 ? 0 : safePage * pageSize + 1}–{Math.min(filtered.length, (safePage + 1) * pageSize)} of {filtered.length} matching ({events.length} in loaded buffer)
          </span>
        </div>

        {hasFilters && (
          <div className="soc-chip-bar" aria-label="Active filters">
            {eventFilterType !== 'ALL' && (
              <span className="soc-filter-chip">
                <span>Type: {sanitizeTelemetryText(eventFilterType)}</span>
                <button type="button" aria-label="Remove event type filter" onClick={() => { onChangeFilterType('ALL'); setPage(0); }}>
                  <X size={12} />
                </button>
              </span>
            )}
            {eventSearchIp.trim() && (
              <span className="soc-filter-chip">
                <span>Query: {sanitizeTelemetryText(eventSearchIp.trim())}</span>
                <button type="button" aria-label="Remove search filter" onClick={() => { onChangeSearchIp(''); setPage(0); }}>
                  <X size={12} />
                </button>
              </span>
            )}
            <button
              type="button"
              className="session-link"
              style={{ fontSize: '12px' }}
              onClick={() => { onChangeFilterType('ALL'); onChangeSearchIp(''); setPage(0); }}
            >
              Clear all filters
            </button>
          </div>
        )}
      </div>

      {/* Enterprise Event Table */}
      <div className="soc-ent-panel">
        {pendingNewCount > 0 && (
          <div className="soc-new-events-bar" role="status" aria-live="polite">
            <span>
              <strong>{pendingNewCount} new {pendingNewCount === 1 ? 'event' : 'events'}</strong> arrived while reviewing historical rows.
            </span>
            <button type="button" className="viewer-button primary" onClick={jumpToLatest}>
              <ArrowUp size={14} />
              <span>Return to latest</span>
            </button>
          </div>
        )}

        <div ref={scrollRef} onScroll={handleScroll} className="soc-ent-scroll live-feed-viewport">
          <table className="soc-ent-table compact">
            <thead>
              <tr>
                <th style={{ width: 36 }} aria-label="Expand details" />
                <th>Timestamp (UTC)</th>
                <th>Category</th>
                <th>Source IP</th>
                <th className="num soc-hide-mobile">Source Port</th>
                <th>Event Type</th>
                <th className="soc-hide-tablet">Session ID</th>
                <th className="soc-hide-tablet">Sensor</th>
              </tr>
            </thead>
            <tbody>
              {initialLoading ? (
                <TableSkeleton columns={8} rows={8} />
              ) : visibleRows.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ padding: '28px 16px', textAlign: 'center', color: 'var(--ds-text-secondary)' }}>
                    {syncError && events.length === 0
                      ? 'Backend telemetry unavailable. Check connection and retry.'
                      : hasFilters
                        ? 'No events in the loaded buffer match the active filters.'
                        : 'No honeypot events recorded yet.'}
                  </td>
                </tr>
              ) : (
                visibleRows.map((ev) => {
                  const isExpanded = expandedIds.has(ev.id);
                  const isNew = highlightedIds.has(ev.id);
                  const badgeInfo = eventTypeToBadge(ev.event_type || '');
                  const safeIp = sanitizeTelemetryText(ev.source_ip);
                  const safeSession = sanitizeTelemetryText(ev.session_id);
                  return (
                    <React.Fragment key={ev.id}>
                      <tr className={`soc-ent-row ${isExpanded ? 'selected' : ''} ${isNew ? 'soc-row-new' : ''}`}>
                        <td>
                          <button
                            type="button"
                            className="soc-expand-btn"
                            aria-expanded={isExpanded}
                            aria-label={isExpanded ? `Collapse event ${ev.id}` : `Expand event ${ev.id}`}
                            onClick={() => toggleExpand(ev.id)}
                          >
                            {isExpanded ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                          </button>
                        </td>
                        <td className="mono" style={{ whiteSpace: 'nowrap', color: 'var(--ds-text-secondary)' }} title={sanitizeTelemetryText(ev.timestamp)}>
                          {formatUtcTimestamp(ev.timestamp)}
                        </td>
                        <td>
                          <SeverityBadge label={badgeInfo.category} variant={badgeInfo.variant} />
                        </td>
                        <td className="mono">
                          <span className="soc-cell-inline">
                            <span>{safeIp}</span>
                            {safeIp !== '—' && <CopyButton value={safeIp} label={`IP ${safeIp}`} />}
                          </span>
                        </td>
                        <td className="mono num soc-hide-mobile">{ev.source_port ?? '—'}</td>
                        <td className="mono soc-nowrap">{sanitizeTelemetryText(ev.event_type)}</td>
                        <td className="mono soc-nowrap soc-hide-tablet">
                          <span className="soc-cell-inline">
                            <button
                              type="button"
                              className="session-link soc-nowrap"
                              onClick={() => onInspectSession(ev.session_id)}
                              title={`Inspect session ${safeSession}`}
                            >
                              {safeSession.length > 16 ? `${safeSession.slice(0, 16)}…` : safeSession}
                            </button>
                            {safeSession !== '—' && <CopyButton value={safeSession} label={`session ${safeSession}`} />}
                          </span>
                        </td>
                        <td className="mono soc-nowrap soc-hide-tablet">{sanitizeTelemetryText(ev.sensor)}</td>
                      </tr>
                      {isExpanded && (
                        <tr className="soc-detail-tr">
                          <td colSpan={8}>
                            <dl className="soc-row-detail">
                              <div className="soc-detail-kv">
                                <dt>Record ID / Event ID</dt>
                                <dd className="mono">#{ev.id} · {sanitizeTelemetryText(ev.event_id)}</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Timestamp (UTC)</dt>
                                <dd className="mono">{sanitizeTelemetryText(ev.timestamp)}</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Ingested At (UTC)</dt>
                                <dd className="mono">{sanitizeTelemetryText(ev.created_at)}</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Source Endpoint</dt>
                                <dd className="mono">{safeIp}:{ev.source_port ?? '—'}</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Full Session ID</dt>
                                <dd className="mono">
                                  <span className="soc-cell-inline">
                                    <span>{safeSession}</span>
                                    {safeSession !== '—' && <CopyButton value={safeSession} label="session ID" />}
                                  </span>
                                </dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Investigation</dt>
                                <dd>
                                  <button type="button" className="viewer-button" onClick={() => onInspectSession(ev.session_id)}>
                                    Inspect session timeline
                                  </button>
                                </dd>
                              </div>
                            </dl>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="soc-pagination">
          <span>
            Page {safePage + 1} of {pageCount} · Sticky live scroll {shouldFreeze ? 'paused while browsing' : 'following newest'}
          </span>
          <div className="soc-pagination-controls">
            <button type="button" className="viewer-button" disabled={safePage === 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>
              Previous
            </button>
            <button type="button" className="viewer-button" disabled={safePage + 1 >= pageCount} onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}>
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  );
});
