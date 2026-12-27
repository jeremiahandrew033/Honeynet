import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Layers, Flag, ShieldAlert, ScanSearch, ArrowDown, ArrowUp, ChevronDown, ChevronRight, X } from 'lucide-react';
import { fetchSessionsPage } from './api';
import { ScopeBar, TableTime } from './InvestigationControls';
import { eventTime, sessionStatus } from './sessionTelemetry';
import {
  CopyButton,
  SearchInput,
  SeverityBadge,
  TableSkeleton,
} from './TablePrimitives';
import {
  formatUtcTimestamp,
  mlLabelToBadge,
  sanitizeTelemetryText,
} from './tableUtils';
import type { SessionRecord, TimeWindowFilter } from './types';

type SortField = 'start_time' | 'duration_sec' | 'login_attempts' | 'commands_count' | 'ml_score';

const scopes = [
  { label: 'All sessions', icon: Layers, matches: () => true },
  { label: 'Malicious', icon: ShieldAlert, matches: (s: SessionRecord) => s.predicted_label === 'MALICIOUS' },
  { label: 'Suspicious', icon: Flag, matches: (s: SessionRecord) => s.predicted_label === 'SUSPICIOUS' },
  { label: 'Needs review', icon: ScanSearch, matches: (s: SessionRecord) => s.ml_review_required === 1 },
];

interface SessionsTableViewProps {
  sessions: SessionRecord[];
  loading: boolean;
  lastSync: string;
  syncError: boolean;
  labelFilter: string;
  onChangeLabelFilter: (val: string) => void;
  statusFilter?: 'ALL' | 'active' | 'closed';
  onChangeStatusFilter?: (val: 'ALL' | 'active' | 'closed') => void;
  searchIp: string;
  onChangeSearchIp: (val: string) => void;
  timeWindow?: TimeWindowFilter | null;
  onClearTimeWindow?: () => void;
  onSelectSession: (sessionId: string) => void;
}

export const SessionsTableView: React.FC<SessionsTableViewProps> = React.memo(({
  sessions,
  loading,
  lastSync,
  syncError,
  labelFilter,
  onChangeLabelFilter,
  statusFilter: controlledStatusFilter,
  onChangeStatusFilter,
  searchIp,
  onChangeSearchIp,
  timeWindow,
  onClearTimeWindow,
  onSelectSession,
}) => {
  const scroll = useRef<HTMLDivElement>(null);
  const [scope, setScope] = useState(0);
  const [localStatusFilter, setLocalStatusFilter] = useState<'ALL' | 'active' | 'closed'>('ALL');
  const statusFilter = controlledStatusFilter ?? localStatusFilter;
  const setStatusFilter = onChangeStatusFilter ?? setLocalStatusFilter;
  const [sortField, setSortField] = useState<SortField>('start_time');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [page, setPage] = useState(0);
  const pageSize = 25;
  const useServerQuery = Boolean(timeWindow) || sessions.length >= 100;
  const [serverPage, setServerPage] = useState<{ rows: SessionRecord[]; total: number } | null>(null);

  const effectiveServerLabel = useMemo(() => {
    if (labelFilter !== 'ALL') return labelFilter;
    if (scope === 1) return 'MALICIOUS';
    if (scope === 2) return 'SUSPICIOUS';
    if (scope === 3) return 'NEEDS_REVIEW';
    return 'ALL';
  }, [labelFilter, scope]);

  useEffect(() => {
    if (!useServerQuery) return;
    let active = true;
    fetchSessionsPage({
      limit: pageSize,
      offset: page * pageSize,
      predicted_label: effectiveServerLabel,
      status: statusFilter,
      search: searchIp,
      date_from: timeWindow?.from,
      date_to: timeWindow?.to,
    })
      .then((res) => {
        if (active) {
          setServerPage({ rows: Array.isArray(res.sessions) ? res.sessions : [], total: res.total });
        }
      })
      .catch(() => {
        if (active) setServerPage(null);
      });
    return () => {
      active = false;
    };
  }, [useServerQuery, page, pageSize, effectiveServerLabel, statusFilter, searchIp, timeWindow?.from, timeWindow?.to, lastSync]);

  const goToPage = (next: number) => {
    setPage(next);
    if (scroll.current) scroll.current.scrollTop = 0;
  };

  const handleSort = (field: SortField) => {
    goToPage(0);
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const searched = useMemo(() => {
    const q = searchIp.trim().toLowerCase();
    const fromMs = timeWindow ? eventTime(timeWindow.from) : NaN;
    const toMs = timeWindow ? eventTime(timeWindow.to) : NaN;
    return sessions.filter((s) => {
      if (statusFilter !== 'ALL' && sessionStatus(s) !== statusFilter) return false;
      if (timeWindow && Number.isFinite(fromMs) && Number.isFinite(toMs)) {
        const stMs = eventTime(s.start_time);
        if (!Number.isFinite(stMs) || stMs < fromMs || stMs >= toMs) return false;
      }
      if (!q) return true;
      return (
        (s.source_ip || '').toLowerCase().includes(q) ||
        (s.session_id || '').toLowerCase().includes(q) ||
        (s.protocol || '').toLowerCase().includes(q)
      );
    });
  }, [sessions, statusFilter, searchIp, timeWindow]);

  const filteredAndSorted = useMemo(() => {
    const list = searched.filter(row => {
      if (!scopes[scope].matches(row)) return false;
      if (labelFilter === 'ALL') return true;
      if (labelFilter === 'FLAGGED') {
        return row.predicted_label === 'MALICIOUS' || row.predicted_label === 'SUSPICIOUS';
      }
      return (row.predicted_label ?? 'UNCLASSIFIED') === labelFilter;
    });
    list.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'start_time') {
        cmp = eventTime(a.start_time) - eventTime(b.start_time);
      } else if (sortField === 'ml_score') {
        cmp = (a.ml_score ?? -1) - (b.ml_score ?? -1);
      } else {
        cmp = (a[sortField] ?? 0) - (b[sortField] ?? 0);
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return list;
  }, [searched, scope, labelFilter, sortField, sortDir]);

  const activeServer = useServerQuery ? serverPage : null;
  const totalMatching = activeServer ? activeServer.total : filteredAndSorted.length;
  const pageCount = Math.max(1, Math.ceil(totalMatching / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  const visibleRows = useMemo(() => {
    if (activeServer) return activeServer.rows;
    return filteredAndSorted.slice(safePage * pageSize, safePage * pageSize + pageSize);
  }, [activeServer, filteredAndSorted, safePage]);

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const hasFilters = Boolean(timeWindow) || scope !== 0 || labelFilter !== 'ALL' || statusFilter !== 'ALL' || searchIp.trim().length > 0;
  const initialLoading = !lastSync && loading && sessions.length === 0;

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) return null;
    return sortDir === 'asc' ? <ArrowUp size={12} /> : <ArrowDown size={12} />;
  };

  const ariaSort = (field: SortField): 'ascending' | 'descending' | 'none' =>
    sortField !== field ? 'none' : sortDir === 'asc' ? 'ascending' : 'descending';

  return (
    <div className="inv-list inv-sessions">
      <div className="soc-page-header">
        <div>
          <h1 className="soc-title">Investigations</h1>
          <p className="soc-subtitle">Inspect a session to review its timeline, classification and supporting evidence.</p>
        </div>
        <details className="inv-note">
          <summary>How to read scores</summary>
          <p>Scores show the fraction of Random Forest trees voting for a class. They are uncalibrated and do not estimate attack probability. Rule severity is independent of the model label.</p>
        </details>
      </div>
      <ScopeBar scopes={scopes} rows={searched} ready={!!lastSync || !!sessions.length} active={labelFilter === 'ALL' ? scope : -1}
        onSelect={index => { setScope(index); onChangeLabelFilter('ALL'); goToPage(0); }} />
      <div className="soc-toolbar-card">
        <div className="soc-toolbar-row">
          <div className="soc-toolbar-controls">
            <SearchInput
              value={searchIp}
              onChange={(v) => { onChangeSearchIp(v); goToPage(0); }}
              placeholder="IP, session ID or protocol"
              ariaLabel="Filter loaded sessions"
            />
            <select
              className="soc-select"
              aria-label="Filter session status"
              value={statusFilter}
              onChange={(e) => { setStatusFilter(e.target.value as 'ALL' | 'active' | 'closed'); goToPage(0); }}
            >
              <option value="ALL">All statuses</option>
              <option value="active">Active</option>
              <option value="closed">Closed</option>
            </select>
            <select
              className="soc-select"
              aria-label="Filter suggested session label"
              value={labelFilter}
              onChange={(e) => { setScope(0); onChangeLabelFilter(e.target.value); goToPage(0); }}
            >
              <option value="ALL">All classifications</option>
              <option value="FLAGGED">Flagged (Malicious + Suspicious)</option>
              <option value="MALICIOUS">Malicious</option>
              <option value="SUSPICIOUS">Suspicious</option>
              <option value="BENIGN">Benign</option>
              <option value="UNCLASSIFIED">Unclassified</option>
            </select>
            <div className="inv-sort">
              <select className="soc-select" aria-label="Sort sessions by" value={sortField}
                onChange={e => handleSort(e.target.value as SortField)}>
                <option value="start_time">Start time</option>
                <option value="duration_sec">Duration</option>
                <option value="login_attempts">Logins</option>
                <option value="commands_count">Commands</option>
                <option value="ml_score">Model score</option>
              </select>
              <button type="button" className="soc-select" onClick={() => handleSort(sortField)}
                aria-label={sortDir === 'asc' ? 'Sort descending' : 'Sort ascending'}>{renderSortIcon(sortField)}</button>
            </div>
          </div>
          <span className="soc-toolbar-meta">
            {activeServer
              ? `${totalMatching} matching sessions`
              : `${filteredAndSorted.length} of ${sessions.length} sessions`}
          </span>
        </div>

        {hasFilters && (
          <div className="soc-chip-bar" aria-label="Active session filters">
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
            {statusFilter !== 'ALL' && (
              <span className="soc-filter-chip">
                <span>Status: {statusFilter}</span>
                <button type="button" aria-label="Remove status filter" onClick={() => { setStatusFilter('ALL'); goToPage(0); }}><X size={12} /></button>
              </span>
            )}
            {labelFilter !== 'ALL' && (
              <span className="soc-filter-chip">
                <span>Class: {labelFilter}</span>
                <button type="button" aria-label="Remove classification filter" onClick={() => { onChangeLabelFilter('ALL'); goToPage(0); }}><X size={12} /></button>
              </span>
            )}
            {searchIp.trim() && (
              <span className="soc-filter-chip">
                <span>Query: {sanitizeTelemetryText(searchIp.trim())}</span>
                <button type="button" aria-label="Remove search filter" onClick={() => { onChangeSearchIp(''); goToPage(0); }}><X size={12} /></button>
              </span>
            )}
            <button
              type="button"
              className="session-link"
              style={{ fontSize: '12px' }}
              onClick={() => { setScope(0); setStatusFilter('ALL'); onChangeLabelFilter('ALL'); onChangeSearchIp(''); onClearTimeWindow?.(); goToPage(0); }}
            >
              Clear all filters
            </button>
          </div>
        )}
      </div>

      {/* Enterprise Sessions Table */}
      <div className="soc-ent-panel">
        <div className="soc-ent-scroll" ref={scroll}>
          <table className="soc-ent-table" aria-label="Recorded sessions">
            <thead>
              <tr>
                <th style={{ width: 36 }} aria-label="Expand features" />
                <th>Source / session</th>
                <th>Status</th>
                <th aria-sort={ariaSort('start_time')} className="inv-when">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('start_time')}>
                    Start (UTC){renderSortIcon('start_time')}
                  </button>
                </th>
                <th aria-sort={ariaSort('duration_sec')} className="num inv-duration">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('duration_sec')}>
                    Duration{renderSortIcon('duration_sec')}
                  </button>
                </th>
                <th aria-sort={ariaSort('login_attempts')} className="num inv-count">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('login_attempts')}>
                    Logins{renderSortIcon('login_attempts')}
                  </button>
                </th>
                <th aria-sort={ariaSort('commands_count')} className="num inv-count">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('commands_count')}>
                    Commands{renderSortIcon('commands_count')}
                  </button>
                </th>
                <th aria-sort={ariaSort('ml_score')}>
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('ml_score')}>
                    Class / score{renderSortIcon('ml_score')}
                  </button>
                </th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {initialLoading ? (
                <TableSkeleton columns={9} rows={6} />
              ) : visibleRows.length === 0 ? (
                <tr>
                  <td colSpan={9} style={{ padding: '28px 16px', textAlign: 'center', color: 'var(--ds-text-secondary)' }}>
                    {syncError && sessions.length === 0
                      ? 'Session telemetry unavailable. Check backend connection.'
                      : hasFilters
                        ? 'No recorded sessions in the fetched snapshot match these filters.'
                        : 'No honeypot sessions recorded yet.'}
                  </td>
                </tr>
              ) : (
                visibleRows.map((s) => {
                  const isExpanded = expandedIds.has(s.session_id);
                  const status = sessionStatus(s);
                  const safeId = sanitizeTelemetryText(s.session_id);
                  const safeIp = sanitizeTelemetryText(s.source_ip);
                  return (
                    <React.Fragment key={s.session_id}>
                      <tr className={`soc-ent-row ${isExpanded ? 'selected' : ''}`}>
                        <td>
                          <button
                            type="button"
                            className="soc-expand-btn"
                            aria-expanded={isExpanded}
                            aria-label={isExpanded ? `Collapse session ${safeId}` : `Expand session ${safeId}`}
                            onClick={() => toggleExpand(s.session_id)}
                          >
                            {isExpanded ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                          </button>
                        </td>
                        <td className="inv-source mono">
                          <span className="soc-cell-inline">
                            <span>{safeIp}</span>
                            {safeIp !== '—' && <CopyButton value={safeIp} label={`IP ${safeIp}`} />}
                          </span>
                          <div className="inv-id">
                            <button type="button" className="session-link" onClick={() => onSelectSession(s.session_id)}
                              title={safeId} aria-label={`Inspect session ${safeId}`}>{safeId}</button>
                            <CopyButton value={safeId} label={`session ${safeId}`} />
                          </div>
                        </td>
                        <td className="inv-status">
                          <SeverityBadge label={status} variant={status === 'active' ? 'active' : 'neutral'} />
                        </td>
                        <td className="inv-when"><TableTime value={s.start_time} /></td>
                        <td className="mono num inv-duration">{s.duration_sec.toFixed(1)}s</td>
                        <td className="mono num inv-count">{s.login_attempts}</td>
                        <td className="mono num inv-count">{s.commands_count}</td>
                        <td className="inv-class">
                          <SeverityBadge label={s.predicted_label || 'Unclassified'} variant={mlLabelToBadge(s.predicted_label)} />
                          <small>{s.ml_score?.toFixed(4) ?? 'Unscored'}{s.ml_review_required === 1 && <b> · Review</b>}</small>
                        </td>
                        <td className="inv-action">
                          <button type="button" className="viewer-button" onClick={() => onSelectSession(s.session_id)}>
                            Inspect
                          </button>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="soc-detail-tr">
                          <td colSpan={9}>
                            <dl className="soc-row-detail">
                              <div className="soc-detail-kv">
                                <dt>Started / duration</dt>
                                <dd className="mono">{formatUtcTimestamp(s.start_time)} · {s.duration_sec.toFixed(1)}s</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Login attempts / commands</dt>
                                <dd className="mono">{s.login_attempts} attempts · {s.commands_count} commands</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Sensor / Protocol</dt>
                                <dd className="mono">{sanitizeTelemetryText(s.sensor)} / {sanitizeTelemetryText(s.protocol)}</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Last Activity (UTC)</dt>
                                <dd className="mono">{formatUtcTimestamp(s.end_time || s.updated_at)}</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Auth Successes / Downloads</dt>
                                <dd className="mono">{s.login_successes} successes · {s.downloads_count} downloads</dd>
                              </div>
                              <div className="soc-detail-kv">
                                <dt>Behavioral Flags</dt>
                                <dd>
                                  {[
                                    s.has_root_attempt ? 'Root attempt' : null,
                                    s.has_recon_command ? 'Recon command' : null,
                                    s.has_suspicious_tool ? 'Suspicious tool' : null,
                                  ].filter(Boolean).join(' · ') || 'None triggered'}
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
          <span>Page {safePage + 1} of {pageCount}</span>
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
