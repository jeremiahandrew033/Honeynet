import React, { useEffect, useMemo, useRef, useState } from 'react';
import { fetchEvents } from './api';
import { TableTime } from './InvestigationControls';
import {
  Activity,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Download,
  Eye,
  KeyRound,
  Pause,
  Play,
  Radio,
  Shield,
  Terminal,
  X,
} from 'lucide-react';
import { eventTime, workspaceTime } from './sessionTelemetry';
import { isCommandActivityEvent, resolveLiveEventsPerMinute } from './telemetryMetrics';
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
import type { LiveEvent, TimeWindowFilter } from './types';

const EVENT_DESCRIPTIONS: Record<string, string> = {
  'cowrie.session.connect': 'Session connected',
  'cowrie.session.closed': 'Session closed',
  'cowrie.login.failed': 'Authentication failed',
  'cowrie.login.success': 'Authentication succeeded',
  'cowrie.command.input': 'Command recorded',
  'cowrie.command.failed': 'Command failed',
  'cowrie.session.file_download': 'File download',
  'cowrie.session.file_upload': 'File upload',
  'cowrie.client.version': 'SSH client banner',
  'cowrie.client.kex': 'SSH key exchange',
  'cowrie.direct-tcpip.request': 'Port forward request',
};

function describeEventType(eventType: string): string {
  return EVENT_DESCRIPTIONS[eventType] ?? sanitizeTelemetryText(eventType);
}

function classifyIpScope(ip: string | null | undefined): string | null {
  if (!ip) return null;
  if (ip === '127.0.0.1' || ip === '::1') return 'Loopback';
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip) || ip.startsWith('10.') || ip.startsWith('192.168.')) {
    return 'Bridge / private';
  }
  return null;
}

const scopes = [
  { label: 'Total events', icon: Activity, matches: () => true },
  { label: 'Auth failures', icon: KeyRound, matches: (e: LiveEvent) => e.event_type === 'cowrie.login.failed' },
  { label: 'Command events', icon: Terminal, matches: (e: LiveEvent) => isCommandActivityEvent(e.event_type) },
  { label: 'File transfers', icon: Download, matches: (e: LiveEvent) => /download|upload/i.test(e.event_type) },
  { label: 'SSH client', icon: Shield, matches: (e: LiveEvent) => e.event_type.startsWith('cowrie.client.') },
  { label: 'Session activity', icon: Radio, matches: (e: LiveEvent) => e.event_type.startsWith('cowrie.session.') },
];

interface LiveEventsViewProps {
  events: LiveEvent[];
  serverEventsLast60s?: number | null;
  serverSyncAtMs?: number | null;
  loading: boolean;
  lastSync: string;
  syncError: boolean;
  isLivePaused: boolean;
  onToggleLivePause: () => void;
  eventFilterType: string;
  onChangeFilterType: (val: string) => void;
  eventSearchIp: string;
  onChangeSearchIp: (val: string) => void;
  timeWindow?: TimeWindowFilter | null;
  onClearTimeWindow?: () => void;
  inspecting: boolean;
  onInspectSession: (event: LiveEvent) => void;
}

export const LiveEventsView: React.FC<LiveEventsViewProps> = React.memo(({
  events,
  serverEventsLast60s,
  serverSyncAtMs,
  loading,
  lastSync,
  syncError,
  isLivePaused,
  onToggleLivePause,
  eventFilterType,
  onChangeFilterType,
  eventSearchIp,
  onChangeSearchIp,
  timeWindow,
  onClearTimeWindow,
  inspecting,
  onInspectSession,
}) => {
  const [scope, setScope] = useState(0);
  const [sensorFilter, setSensorFilter] = useState<string>('ALL');
  const [groupRepetitive, setGroupRepetitive] = useState(false);
  const [wallNowMs, setWallNowMs] = useState<number>(() => Date.now());
  const [selectedEvent, setSelectedEvent] = useState<LiveEvent | null>(null);
  const [drawerWidth, setDrawerWidth] = useState<number>(480);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const id = window.setInterval(() => setWallNowMs(Date.now()), 5000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    if (!selectedEvent) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setSelectedEvent(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [selectedEvent]);

  const [isPinnedTop, setIsPinnedTop] = useState(true);
  const [frozenSnapshot, setFrozenSnapshot] = useState<LiveEvent[] | null>(null);
  const [expandedIds, setExpandedIds] = useState<Set<number>>(() => new Set());
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(50);

  // Freeze snapshot while analyst scrolled down, on page > 0, or inspecting an event/session
  const shouldFreeze = !isPinnedTop || page > 0 || inspecting || selectedEvent !== null;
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

  useEffect(() => {
    if (inspecting && pendingNewCount > 0) setIsPinnedTop(false);
  }, [inspecting, pendingNewCount]);

  const eventTypes = useMemo(
    () => Array.from(new Set([...activeDataset.map(e => e.event_type), eventFilterType]))
      .filter(type => type && type !== 'ALL' && type !== 'COMMAND_ACTIVITY').sort(),
    [activeDataset, eventFilterType],
  );

  const searched = useMemo(() => {
    const q = eventSearchIp.trim().toLowerCase();
    const fromMs = timeWindow ? eventTime(timeWindow.from) : NaN;
    const toMs = timeWindow ? eventTime(timeWindow.to) : NaN;
    return activeDataset.filter((e) => {
      if (timeWindow && Number.isFinite(fromMs) && Number.isFinite(toMs)) {
        const ms = eventTime(e.timestamp);
        if (!Number.isFinite(ms) || ms < fromMs || ms >= toMs) return false;
      }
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
  }, [activeDataset, eventSearchIp, timeWindow]);

  const sensors = useMemo(
    () => Array.from(new Set(activeDataset.map(e => e.sensor).filter((s): s is string => Boolean(s)))).sort(),
    [activeDataset],
  );

  const eventsPerMinute = useMemo(
    () => resolveLiveEventsPerMinute(events, wallNowMs, serverEventsLast60s, serverSyncAtMs),
    [events, wallNowMs, serverEventsLast60s, serverSyncAtMs],
  );

  const lastEventTime = useMemo(() => {
    const times = events.map((e) => eventTime(e.timestamp)).filter(Number.isFinite);
    return times.length ? workspaceTime(new Date(Math.max(...times)).toISOString()) : 'None';
  }, [events]);

  const filtered = useMemo(() => searched.filter(row => {
    if (!scopes[scope].matches(row)) return false;
    if (sensorFilter !== 'ALL' && (row.sensor ?? '') !== sensorFilter) return false;
    if (eventFilterType === 'ALL') return true;
    if (eventFilterType === 'COMMAND_ACTIVITY') return isCommandActivityEvent(row.event_type);
    return row.event_type === eventFilterType;
  }), [searched, scope, eventFilterType, sensorFilter]);

  const effectiveServerEventType = useMemo(() => {
    if (eventFilterType !== 'ALL') return eventFilterType;
    if (scope === 1) return 'cowrie.login.failed';
    if (scope === 2) return 'COMMAND_ACTIVITY';
    if (scope === 3) return 'FILE_TRANSFERS';
    return 'ALL';
  }, [eventFilterType, scope]);

  const useServerQuery =
    !groupRepetitive &&
    (Boolean(timeWindow) ||
      (events.length >= 100 &&
        (page > 0 || effectiveServerEventType !== 'ALL' || sensorFilter !== 'ALL' || eventSearchIp.trim().length > 0)));
  const [serverPage, setServerPage] = useState<{ rows: LiveEvent[]; total: number } | null>(null);

  useEffect(() => {
    if (!useServerQuery) return;
    let active = true;
    fetchEvents({
      limit: pageSize,
      offset: page * pageSize,
      event_type: effectiveServerEventType,
      sensor: sensorFilter,
      search: eventSearchIp,
      date_from: timeWindow?.from,
      date_to: timeWindow?.to,
    })
      .then((res) => {
        if (active && res && Array.isArray(res.events)) {
          setServerPage({
            rows: res.events,
            total: typeof res.total === 'number' ? res.total : res.events.length,
          });
        }
      })
      .catch(() => {
        if (active) setServerPage(null);
      });
    return () => {
      active = false;
    };
  }, [useServerQuery, page, pageSize, effectiveServerEventType, sensorFilter, eventSearchIp, timeWindow?.from, timeWindow?.to, lastSync]);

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

  const activeServer = useServerQuery ? serverPage : null;
  const totalMatching = activeServer ? activeServer.total : groupedRows.length;
  const pageCount = Math.max(1, Math.ceil(totalMatching / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  const visibleRows = useMemo(() => {
    if (activeServer) return activeServer.rows;
    return groupedRows.slice(safePage * pageSize, safePage * pageSize + pageSize).map(g => g.lead);
  }, [activeServer, groupedRows, safePage, pageSize]);
  const groupCountById = useMemo(() => {
    const map = new Map<number, number>();
    for (const g of groupedRows) map.set(g.lead.id, g.count);
    return map;
  }, [groupedRows]);
  const groupMembersById = useMemo(() => {
    const map = new Map<number, LiveEvent[]>();
    for (const g of groupedRows) map.set(g.lead.id, g.members);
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

  const startDrawerResize = (e: React.MouseEvent<HTMLButtonElement>) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = drawerWidth;
    const onMove = (ev: MouseEvent) => {
      setDrawerWidth(Math.min(720, Math.max(360, startW + (startX - ev.clientX))));
    };
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  const hasFilters = Boolean(timeWindow) || scope !== 0 || eventFilterType !== 'ALL' || sensorFilter !== 'ALL' || eventSearchIp.trim().length > 0;
  const initialLoading = !lastSync && loading && events.length === 0;
  useArrivalHighlights(scrollRef, events, !shouldFreeze && !isLivePaused, Boolean(lastSync));

  const scopeCounts = useMemo(
    () => scopes.map((s) => searched.filter(s.matches).length),
    [searched],
  );

  return (
    <div className="inv-list inv-events">
      <div className="soc-page-header">
        <div>
          <h1 className="soc-title">Threat Monitoring</h1>
          <p className="soc-subtitle">
            Cowrie events · UTC · Last event: {lastEventTime} · Credentials redacted
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <SeverityBadge
            label={isLivePaused ? 'Rate paused' : `${eventsPerMinute} ev/min (UTC)`}
            variant={isLivePaused ? 'neutral' : eventsPerMinute > 0 ? 'low' : 'neutral'}
          />
          <SeverityBadge
            label={syncError ? 'Disconnected' : isLivePaused ? 'Paused' : lastSync ? 'Live' : 'Connecting'}
            variant={syncError ? 'critical' : isLivePaused || !lastSync ? 'neutral' : 'active'}
          />
          {!isPinnedTop && (
            <button type="button" className="viewer-button" onClick={jumpToLatest}>
              <ArrowUp size={14} />
              <span>Return to latest</span>
            </button>
          )}
          <button type="button" className="viewer-button" onClick={onToggleLivePause}>
            {isLivePaused ? <Play size={14} /> : <Pause size={14} />}
            <span>{isLivePaused ? 'Resume stream' : 'Pause stream'}</span>
          </button>
        </div>
      </div>

      {/* Interactive 6-Category Summary Strip */}
      <section className="soc-metrics-strip" aria-label="Event category summary">
        {scopes.map((s, idx) => {
          const Icon = s.icon;
          const active = eventFilterType === 'ALL' && scope === idx;
          return (
            <button
              key={s.label}
              type="button"
              className={`soc-metric-card ${active ? 'tone-warning' : ''}`}
              aria-pressed={active}
              onClick={() => { setScope(idx); onChangeFilterType('ALL'); goToPage(0); }}
              style={{
                textAlign: 'left',
                cursor: 'pointer',
                background: active ? 'var(--ds-accent-subtle)' : undefined,
              }}
            >
              <div className="soc-metric-head">
                <span className="soc-metric-label">{s.label}</span>
                <Icon size={15} className="soc-metric-icon" aria-hidden="true" />
              </div>
              <div className="soc-metric-value">
                {lastSync || events.length ? scopeCounts[idx].toLocaleString() : '—'}
              </div>
              <div className="soc-metric-context">
                {hasFilters ? 'Filtered loaded buffer' : `In ${activeDataset.length} loaded`}
              </div>
            </button>
          );
        })}
      </section>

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
              <option value="COMMAND_ACTIVITY">Command activity (input + failed)</option>
              {eventTypes.map((t) => (
                <option key={t} value={t}>{describeEventType(t)} ({sanitizeTelemetryText(t)})</option>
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
            {activeServer
              ? `${totalMatching} matching retained events`
              : groupRepetitive
                ? `${groupedRows.length} groups (${filtered.length} loaded)`
                : `${filtered.length} of ${activeDataset.length} loaded`}
          </span>
        </div>

        {hasFilters && (
          <div className="soc-chip-bar" aria-label="Active filters">
            {timeWindow && (
              <span className="soc-filter-chip">
                <span>Window: {sanitizeTelemetryText(timeWindow.range)}</span>
                {onClearTimeWindow && (
                  <button type="button" aria-label="Remove time window filter" onClick={() => { onClearTimeWindow(); goToPage(0); }}>
                    <X size={12} />
                  </button>
                )}
              </span>
            )}
            {scope !== 0 && eventFilterType === 'ALL' && (
              <span className="soc-filter-chip">
                <span>Category: {scopes[scope].label}</span>
                <button type="button" aria-label="Remove category filter" onClick={() => { setScope(0); goToPage(0); }}>
                  <X size={12} />
                </button>
              </span>
            )}
            {eventFilterType !== 'ALL' && (
              <span className="soc-filter-chip">
                <span>Type: {eventFilterType === 'COMMAND_ACTIVITY' ? 'Command activity' : sanitizeTelemetryText(eventFilterType)}</span>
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
              onClick={() => { setScope(0); onChangeFilterType('ALL'); setSensorFilter('ALL'); onChangeSearchIp(''); onClearTimeWindow?.(); goToPage(0); }}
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
              <strong>{pendingNewCount} new {pendingNewCount === 1 ? 'event' : 'events'}</strong> since you paused following.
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
                <th>Observed Source</th>
                <th className="num inv-port">Port</th>
                <th>Event Description</th>
                <th>Session</th>
                <th className="inv-sensor">Sensor</th>
                <th style={{ width: 98 }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {initialLoading ? (
                <TableSkeleton columns={9} rows={8} />
              ) : visibleRows.length === 0 ? (
                <tr>
                  <td colSpan={9} style={{ padding: '28px 16px', textAlign: 'center', color: 'var(--ds-text-secondary)' }}>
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
                  const isSelected = selectedEvent?.id === ev.id;
                  const badgeInfo = eventTypeToBadge(ev.event_type || '');
                  const safeIp = sanitizeTelemetryText(ev.source_ip);
                  const safeSession = sanitizeTelemetryText(ev.session_id);
                  const ipScope = classifyIpScope(ev.source_ip);
                  return (
                    <React.Fragment key={ev.id}>
                      <tr
                        data-event-id={ev.id}
                        className={`soc-ent-row${isExpanded || isSelected ? ' selected' : ''}`}
                      >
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
                            <span title={ipScope ?? undefined}>{safeIp}</span>
                            {safeIp !== '—' && <CopyButton value={safeIp} label={`IP ${safeIp}`} />}
                          </span>
                        </td>
                        <td className="mono num inv-port">{ev.source_port ?? '—'}</td>
                        <td className="inv-type" title={ev.event_type}>
                          <span className="soc-cell-inline">
                            <span style={{ fontWeight: 500 }}>{describeEventType(ev.event_type || '')}</span>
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
                              {safeSession.length > 14 ? `${safeSession.slice(0, 14)}…` : safeSession}
                            </button>
                            {safeSession !== '—' && <CopyButton value={safeSession} label={`session ${safeSession}`} />}
                          </span>
                        </td>
                        <td className="mono inv-sensor">{sanitizeTelemetryText(ev.sensor)}</td>
                        <td>
                          <button
                            type="button"
                            className="viewer-button"
                            style={{ minHeight: 28, padding: '2px 10px', fontSize: 12, whiteSpace: 'nowrap' }}
                            aria-label={`Open event ${ev.id} drawer`}
                            onClick={() => setSelectedEvent(ev)}
                          >
                            <Eye size={12} />
                            <span>Inspect</span>
                          </button>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="soc-detail-tr">
                          <td colSpan={9}>
                            <dl className="soc-row-detail">
                              <div className="soc-detail-kv">
                                <dt>Record ID / Event Identifier</dt>
                                <dd className="mono">#{ev.id} · {sanitizeTelemetryText(ev.event_type)} ({sanitizeTelemetryText(ev.event_id)})</dd>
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
                                <dd className="mono">{safeIp}:{ev.source_port ?? '—'}{ipScope ? ` (${ipScope})` : ''}</dd>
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
                                <dd style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                                  <button type="button" className="viewer-button" disabled={!ev.session_id} onClick={() => onInspectSession(ev)}>
                                    Open session
                                  </button>
                                  <button type="button" className="viewer-button" onClick={() => setSelectedEvent(ev)}>
                                    Open event drawer
                                  </button>
                                </dd>
                              </div>
                            </dl>
                            {groupRepetitive && (groupMembersById.get(ev.id)?.length ?? 0) > 1 && (
                              <div style={{ marginTop: 10, paddingTop: 10, borderTop: '1px solid var(--ds-border)' }}>
                                <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--ds-text-secondary)', marginBottom: 6 }}>
                                  Grouped occurrences ({groupMembersById.get(ev.id)!.length} individual events)
                                </div>
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 4, maxHeight: 200, overflowY: 'auto' }}>
                                  {groupMembersById.get(ev.id)!.map((member) => (
                                    <div
                                      key={member.id}
                                      style={{
                                        display: 'flex',
                                        alignItems: 'center',
                                        justifyContent: 'space-between',
                                        gap: 10,
                                        padding: '4px 8px',
                                        borderRadius: 4,
                                        background: 'var(--ds-surface)',
                                        fontSize: 12,
                                      }}
                                    >
                                      <span className="mono">
                                        #{member.id} · {sanitizeTelemetryText(member.timestamp)} · port {member.source_port ?? '—'}
                                      </span>
                                      <button
                                        type="button"
                                        className="viewer-button"
                                        style={{ padding: '2px 8px', fontSize: 11 }}
                                        disabled={!member.session_id}
                                        aria-label={`Inspect grouped event ${member.id}`}
                                        onClick={() => onInspectSession(member)}
                                      >
                                        Inspect #{member.id}
                                      </button>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}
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

      {/* Stage 3: Right-Side Resizable Event Inspection Drawer */}
      {selectedEvent && (
        <div
          className="soc-drawer-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setSelectedEvent(null);
          }}
        >
          <aside
            className="soc-drawer"
            role="dialog"
            aria-modal="true"
            aria-label="Event evidence"
            style={{ '--soc-drawer-w': `${drawerWidth}px` } as React.CSSProperties}
          >
            <button
              type="button"
              className="soc-drawer-resizer"
              aria-label="Resize event drawer"
              onMouseDown={startDrawerResize}
            />
            <header className="soc-drawer-head">
              <div>
                <h2>{describeEventType(selectedEvent.event_type || '')}</h2>
                <span className="mono" style={{ fontSize: 11.5, color: 'var(--ds-text-muted)' }}>
                  #{selectedEvent.id} · {sanitizeTelemetryText(selectedEvent.event_type)}
                </span>
              </div>
              <button
                type="button"
                className="soc-toggle-btn"
                aria-label="Close event drawer"
                onClick={() => setSelectedEvent(null)}
              >
                <X size={16} />
              </button>
            </header>

            <div className="soc-drawer-body">
              <div className="soc-drawer-section">
                <h3>Event Summary</h3>
                <div className="tw-kv-row">
                  <span>Category</span>
                  <SeverityBadge
                    label={eventTypeToBadge(selectedEvent.event_type || '').category}
                    variant={eventTypeToBadge(selectedEvent.event_type || '').variant}
                  />
                </div>
                <div className="tw-kv-row">
                  <span>Timestamp (UTC)</span>
                  <span className="tw-kv-val mono">{sanitizeTelemetryText(selectedEvent.timestamp)}</span>
                </div>
                <div className="tw-kv-row">
                  <span>Ingested At (UTC)</span>
                  <span className="tw-kv-val mono">{sanitizeTelemetryText(selectedEvent.created_at)}</span>
                </div>
                <div className="tw-kv-row">
                  <span>Event ID</span>
                  <span className="tw-kv-val mono">
                    {sanitizeTelemetryText(selectedEvent.event_id)}
                    <CopyButton value={selectedEvent.event_id} label="event ID" />
                  </span>
                </div>
              </div>

              <div className="soc-drawer-section">
                <h3>Network &amp; Sensor Context</h3>
                <div className="tw-kv-row">
                  <span>Observed Source</span>
                  <span className="tw-kv-val mono">
                    {sanitizeTelemetryText(selectedEvent.source_ip)}:{selectedEvent.source_port ?? '—'}
                    {selectedEvent.source_ip && <CopyButton value={selectedEvent.source_ip} label="source IP" />}
                  </span>
                </div>
                {classifyIpScope(selectedEvent.source_ip) && (
                  <div className="tw-kv-row">
                    <span>Address Scope</span>
                    <span className="tw-kv-val">{classifyIpScope(selectedEvent.source_ip)} (not attacker identity)</span>
                  </div>
                )}
                <div className="tw-kv-row">
                  <span>Session Reference</span>
                  <span className="tw-kv-val mono">
                    {sanitizeTelemetryText(selectedEvent.session_id)}
                    {selectedEvent.session_id && <CopyButton value={selectedEvent.session_id} label="session ID" />}
                  </span>
                </div>
                <div className="tw-kv-row">
                  <span>Sensor</span>
                  <span className="tw-kv-val mono">{sanitizeTelemetryText(selectedEvent.sensor)}</span>
                </div>
              </div>

              <div className="soc-drawer-section">
                <h3>Sanitized Event Policy</h3>
                <p style={{ margin: 0, fontSize: 12.5, color: 'var(--ds-text-secondary)', lineHeight: 1.5 }}>
                  Raw credentials, secrets, and arbitrary payloads are redacted before storage. All captured strings are rendered as untrusted plain text.
                </p>
              </div>
            </div>

            <footer className="soc-drawer-actions">
              <button
                type="button"
                className="viewer-button primary"
                disabled={!selectedEvent.session_id}
                onClick={() => {
                  const target = selectedEvent;
                  setSelectedEvent(null);
                  onInspectSession(target);
                }}
              >
                Open session
              </button>
              <button
                type="button"
                className="viewer-button"
                disabled={!selectedEvent.session_id}
                onClick={() => {
                  onChangeSearchIp(selectedEvent.session_id);
                  setSelectedEvent(null);
                  goToPage(0);
                }}
              >
                View related events
              </button>
            </footer>
          </aside>
        </div>
      )}
    </div>
  );
});
