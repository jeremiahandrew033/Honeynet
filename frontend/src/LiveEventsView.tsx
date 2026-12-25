import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ScopeBar, TableTime } from './InvestigationControls';
import { Activity, KeyRound, Terminal, Download, ArrowUp, ChevronDown, ChevronRight, Pause, Play, X } from 'lucide-react';
import {
  CopyButton,
  SearchInput,
  SeverityBadge,
  TableSkeleton,
} from './TablePrimitives';
import {
  eventTypeToBadge,
  sanitizeTelemetryText,
} from './tableUtils';
import { useArrivalHighlights } from './useTelemetryMotion';
import type { LiveEvent } from './types';

const scopes = [
  { label: 'All events', icon: Activity, matches: () => true },
  { label: 'Failed logins', icon: KeyRound, matches: (e: LiveEvent) => e.event_type === 'cowrie.login.failed' },
  { label: 'Commands', icon: Terminal, matches: (e: LiveEvent) => e.event_type === 'cowrie.command.input' || e.event_type === 'cowrie.command.failed' },
  { label: 'Transfers', icon: Download, matches: (e: LiveEvent) => /download|upload/i.test(e.event_type) },
];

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
  inspecting: boolean;
  onInspectSession: (event: LiveEvent) => void;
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
  inspecting,
  onInspectSession,
}) => {
  const [scope, setScope] = useState(0);
  const [sensorFilter, setSensorFilter] = useState<string>('ALL');
  const [groupRepetitive, setGroupRepetitive] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const [isPinnedTop, setIsPinnedTop] = useState(true);
  const [frozenSnapshot, setFrozenSnapshot] = useState<LiveEvent[] | null>(null);
  const [expandedIds, setExpandedIds] = useState<Set<number>>(() => new Set());
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(50);

  // Freeze snapshot while analyst scrolled down or on page > 0 so incoming events never jump rows
  const shouldFreeze = !isPinnedTop || page > 0 || inspecting;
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

  // Keep the triggering row in place if data arrives while the dialog owns focus.
  useEffect(() => {
    if (inspecting && pendingNewCount > 0) setIsPinnedTop(false);
  }, [inspecting, pendingNewCount]);

  const eventTypes = useMemo(
    () => Array.from(new Set([...activeDataset.map(e => e.event_type), eventFilterType]))
      .filter(type => type && type !== 'ALL').sort(),
    [activeDataset, eventFilterType],
  );

  const searched = useMemo(() => {
    const q = eventSearchIp.trim().toLowerCase();
    return activeDataset.filter((e) => {
      if (!q) return true;
      if (q.startsWith('ip:')) return (e.source_ip || '').toLowerCase() === q.slice(3).trim();
      return (
        (e.source_ip || '').toLowerCase().includes(q) ||
        (e.session_id || '').toLowerCase().includes(q) ||
        String(e.source_port ?? '').includes(q) ||
        (e.event_type || '').toLowerCase().includes(q) ||
        (e.sensor || '').toLowerCase().includes(q)
      );
    });
  }, [activeDataset, eventSearchIp]);

  const sensors = useMemo(
    () => Array.from(new Set(activeDataset.map(e => e.sensor).filter((s): s is string => Boolean(s)))).sort(),
    [activeDataset],
  );

  const eventsPerMinute = useMemo(() => {
    if (!activeDataset.length) return 0;
    const latestMs = Math.max(...activeDataset.map(e => Date.parse(e.timestamp)).filter(Number.isFinite));
    if (!Number.isFinite(latestMs)) return 0;
    const cutoff = latestMs - 60_000;
    return activeDataset.filter(e => {
      const ms = Date.parse(e.timestamp);
      return Number.isFinite(ms) && ms >= cutoff;
    }).length;
  }, [activeDataset]);

  const filtered = useMemo(() => searched.filter(row =>
    scopes[scope].matches(row) &&
    (eventFilterType === 'ALL' || row.event_type === eventFilterType) &&
    (sensorFilter === 'ALL' || (row.sensor ?? '') === sensorFilter)
  ), [searched, scope, eventFilterType, sensorFilter]);

  const groupedRows = useMemo(() => {
    if (!groupRepetitive) return filtered.map(ev => ({ lead: ev, count: 1, members: [ev] }));
    const groups: { lead: LiveEvent; count: number; members: LiveEvent[] }[] = [];
    for (const ev of filtered) {
      const prev = groups[groups.length - 1];
      if (
        prev &&
        prev.lead.session_id === ev.session_id &&
        (prev.lead.sensor ?? '') === (ev.sensor ?? '') &&
        prev.lead.event_type === ev.event_type
      ) {
        prev.count += 1;
        prev.members.push(ev);
      } else {
        groups.push({ lead: ev, count: 1, members: [ev] });
      }
    }
    return groups;
  }, [filtered, groupRepetitive]);

  const pageCount = Math.max(1, Math.ceil(groupedRows.length / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  const visibleRows = useMemo(
    () => groupedRows.slice(safePage * pageSize, safePage * pageSize + pageSize).map(g => g.lead),
    [groupedRows, safePage, pageSize],
  );
  const groupCountById = useMemo(() => {
    const map = new Map<number, number>();
    for (const g of groupedRows) map.set(g.lead.id, g.count);
    return map;
  }, [groupedRows]);

  const goToPage = (next: number) => {
    setPage(next);
    setIsPinnedTop(true);
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  };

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
    goToPage(0);
    setFrozenSnapshot(null);
  };

  const hasFilters = scope !== 0 || eventFilterType !== 'ALL' || sensorFilter !== 'ALL' || eventSearchIp.trim().length > 0;
  const initialLoading = !lastSync && loading && events.length === 0;
  useArrivalHighlights(scrollRef, events, !shouldFreeze && !isLivePaused, Boolean(lastSync));

  return (
    <div className="inv-list inv-events">
      <div className="soc-page-header">
        <div>
          <h1 className="soc-title">Threat Monitoring</h1>
          <p className="soc-subtitle">
            Cowrie events · Times in UTC · Credentials redacted
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <SeverityBadge
            label={`${eventsPerMinute} ev/min`}
            variant="low"
          />
          <SeverityBadge
            label={syncError ? 'Stale snapshot' : isLivePaused ? 'Stream paused' : lastSync ? 'Auto-refresh on' : 'Connecting'}
            variant={syncError ? 'medium' : isLivePaused || !lastSync ? 'neutral' : 'active'}
          />
          <button type="button" className="viewer-button" onClick={onToggleLivePause}>
            {isLivePaused ? <Play size={14} /> : <Pause size={14} />}
            <span>{isLivePaused ? 'Resume stream' : 'Pause stream'}</span>
          </button>
        </div>
      </div>

      <ScopeBar scopes={scopes} rows={searched} ready={!!lastSync || !!events.length} active={eventFilterType === 'ALL' ? scope : -1}
        onSelect={index => { setScope(index); onChangeFilterType('ALL'); goToPage(0); }} />
      <div className="soc-toolbar-card">
        <div className="soc-toolbar-row">
          <div className="soc-toolbar-controls">
            <SearchInput
              value={eventSearchIp}
              onChange={(v) => { onChangeSearchIp(v); goToPage(0); }}
              placeholder="IP, port, session, event or sensor"
              ariaLabel="Filter loaded events"
            />
            <select
              className="soc-select"
              aria-label="Filter event type"
              value={eventFilterType}
              onChange={(e) => { setScope(0); onChangeFilterType(e.target.value); goToPage(0); }}
            >
              <option value="ALL">All event types</option>
              {eventTypes.map((t) => (
                <option key={t} value={t}>{sanitizeTelemetryText(t)}</option>
              ))}
            </select>
            <select
              className="soc-select"
              aria-label="Filter sensor"
              value={sensorFilter}
              onChange={(e) => { setSensorFilter(e.target.value); goToPage(0); }}
            >
              <option value="ALL">All sensors</option>
              {sensors.map((s) => (
                <option key={s} value={s}>{sanitizeTelemetryText(s)}</option>
              ))}
            </select>
            <button
              type="button"
              className="viewer-button"
              aria-pressed={groupRepetitive}
              onClick={() => { setGroupRepetitive(g => !g); goToPage(0); }}
            >
              {groupRepetitive ? 'Grouped' : 'Group repetitive'}
            </button>
            <select
              className="soc-select"
              aria-label="Rows per page"
              value={pageSize}
              onChange={(e) => { setPageSize(Number(e.target.value)); goToPage(0); }}
            >
              <option value={50}>50 / page</option>
              <option value={100}>100 / page</option>
            </select>
          </div>

          <span className="soc-toolbar-meta">
            {groupRepetitive ? `${groupedRows.length} groups (${filtered.length} events)` : `${filtered.length} of ${activeDataset.length} events`}
          </span>
        </div>

        {hasFilters && (
          <div className="soc-chip-bar" aria-label="Active filters">
            {eventFilterType !== 'ALL' && (
              <span className="soc-filter-chip">
                <span>Type: {sanitizeTelemetryText(eventFilterType)}</span>
                <button type="button" aria-label="Remove event type filter" onClick={() => { onChangeFilterType('ALL'); goToPage(0); }}>
                  <X size={12} />
                </button>
              </span>
            )}
            {eventSearchIp.trim() && (
              <span className="soc-filter-chip">
                <span>Query: {sanitizeTelemetryText(eventSearchIp.trim())}</span>
                <button type="button" aria-label="Remove search filter" onClick={() => { onChangeSearchIp(''); goToPage(0); }}>
                  <X size={12} />
                </button>
              </span>
            )}
            {sensorFilter !== 'ALL' && (
              <span className="soc-filter-chip">
                <span>Sensor: {sanitizeTelemetryText(sensorFilter)}</span>
                <button type="button" aria-label="Remove sensor filter" onClick={() => { setSensorFilter('ALL'); goToPage(0); }}>
                  <X size={12} />
                </button>
              </span>
            )}
            <button
              type="button"
              className="session-link"
              style={{ fontSize: '12px' }}
              onClick={() => { setScope(0); onChangeFilterType('ALL'); setSensorFilter('ALL'); onChangeSearchIp(''); goToPage(0); }}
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
              <strong>{pendingNewCount} new {pendingNewCount === 1 ? 'event' : 'events'}</strong> since you stopped following.
            </span>
            <button type="button" className="viewer-button primary" onClick={jumpToLatest}>
              <ArrowUp size={14} />
              <span>Return to latest</span>
            </button>
          </div>
        )}

        <div ref={scrollRef} onScroll={handleScroll} className="soc-ent-scroll live-feed-viewport">
          <table className="soc-ent-table compact" aria-label="Recorded events">
            <thead>
              <tr>
                <th style={{ width: 36 }} aria-label="Expand details" />
                <th>Time (UTC)</th>
                <th>Category</th>
                <th>Source IP</th>
                <th className="num inv-port">Port</th>
                <th>Event Type</th>
                <th>Session</th>
                <th className="inv-sensor">Sensor</th>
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
                  const badgeInfo = eventTypeToBadge(ev.event_type || '');
                  const safeIp = sanitizeTelemetryText(ev.source_ip);
                  const safeSession = sanitizeTelemetryText(ev.session_id);
                  return (
                    <React.Fragment key={ev.id}>
                      <tr data-event-id={ev.id} className={`soc-ent-row${isExpanded ? ' selected' : ''}`}>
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
                        <td className="inv-when"><TableTime value={ev.timestamp} /></td>
                        <td className="inv-category">
                          <SeverityBadge label={badgeInfo.category} variant={badgeInfo.variant} />
                        </td>
                        <td className="mono inv-source">
                          <span className="soc-cell-inline">
                            <span>{safeIp}</span>
                            {safeIp !== '—' && <CopyButton value={safeIp} label={`IP ${safeIp}`} />}
                          </span>
                        </td>
                        <td className="mono num inv-port">{ev.source_port ?? '—'}</td>
                        <td className="mono inv-type">
                          <span className="soc-cell-inline">
                            <span>{sanitizeTelemetryText(ev.event_type)}</span>
                            {groupRepetitive && (groupCountById.get(ev.id) ?? 1) > 1 && (
                              <SeverityBadge label={`×${groupCountById.get(ev.id)}`} variant="neutral" showDot={false} />
                            )}
                          </span>
                        </td>
                        <td className="mono inv-session">
                          <span className="soc-cell-inline">
                            <button
                              type="button"
                              className="session-link"
                              aria-label={`Inspect session ${safeSession} at event ${ev.id}`}
                              disabled={!ev.session_id}
                              onClick={() => onInspectSession(ev)}
                              title={`Inspect session ${safeSession}`}
                            >
                              {safeSession.length > 16 ? `${safeSession.slice(0, 16)}…` : safeSession}
                            </button>
                            {safeSession !== '—' && <CopyButton value={safeSession} label={`session ${safeSession}`} />}
                          </span>
                        </td>
                        <td className="mono inv-sensor">{sanitizeTelemetryText(ev.sensor)}</td>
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
                                <dt>Session ID</dt>
                                <dd className="mono">
                                  <span className="soc-cell-inline">
                                    <span>{safeSession}</span>
                                    {safeSession !== '—' && <CopyButton value={safeSession} label="session ID" />}
                                  </span>
                                </dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Sensor</dt>
                                <dd>{sanitizeTelemetryText(ev.sensor)}</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Investigation</dt>
                                <dd>
                                  <button type="button" className="viewer-button" disabled={!ev.session_id} onClick={() => onInspectSession(ev)}>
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
            Page {safePage + 1} of {pageCount} · {isLivePaused ? 'Paused' : syncError ? 'Last snapshot' : shouldFreeze ? 'Reviewing history' : 'Newest first'}
          </span>
          <div className="soc-pagination-controls">
            <button type="button" className="viewer-button" disabled={safePage === 0} onClick={() => goToPage(safePage - 1)}>
              Previous
            </button>
            <button type="button" className="viewer-button" disabled={safePage + 1 >= pageCount} onClick={() => goToPage(safePage + 1)}>
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  );
});
