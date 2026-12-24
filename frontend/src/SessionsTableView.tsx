import React, { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, X } from 'lucide-react';
import { AttackMappingPanel } from './AttackMappingPanel';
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
import type { SessionDetail, SessionRecord } from './types';

type SortField = 'start_time' | 'duration_sec' | 'login_attempts' | 'commands_count' | 'ml_score';

interface SessionsTableViewProps {
  sessions: SessionRecord[];
  sessionDetail: SessionDetail | null;
  loading: boolean;
  lastSync: string;
  syncError: boolean;
  labelFilter: string;
  onChangeLabelFilter: (val: string) => void;
  searchIp: string;
  onChangeSearchIp: (val: string) => void;
  onSelectSession: (sessionId: string) => void;
  onCloseSessionDetail: () => void;
}

export const SessionsTableView: React.FC<SessionsTableViewProps> = React.memo(({
  sessions,
  sessionDetail,
  loading,
  lastSync,
  syncError,
  labelFilter,
  onChangeLabelFilter,
  searchIp,
  onChangeSearchIp,
  onSelectSession,
  onCloseSessionDetail,
}) => {
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'active' | 'closed'>('ALL');
  const [sortField, setSortField] = useState<SortField>('start_time');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [page, setPage] = useState(0);
  const pageSize = 25;

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const filteredAndSorted = useMemo(() => {
    const q = searchIp.trim().toLowerCase();
    const list = sessions.filter((s) => {
      if (labelFilter !== 'ALL' && s.predicted_label !== labelFilter) return false;
      if (statusFilter !== 'ALL' && s.status !== statusFilter) return false;
      if (!q) return true;
      return (
        (s.source_ip || '').toLowerCase().includes(q) ||
        (s.session_id || '').toLowerCase().includes(q) ||
        (s.protocol || '').toLowerCase().includes(q)
      );
    });

    list.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'start_time') {
        cmp = (a.start_time || '').localeCompare(b.start_time || '');
      } else if (sortField === 'ml_score') {
        cmp = (a.ml_score ?? -1) - (b.ml_score ?? -1);
      } else {
        cmp = (a[sortField] ?? 0) - (b[sortField] ?? 0);
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return list;
  }, [sessions, labelFilter, statusFilter, searchIp, sortField, sortDir]);

  const pageCount = Math.max(1, Math.ceil(filteredAndSorted.length / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  const visibleRows = useMemo(
    () => filteredAndSorted.slice(safePage * pageSize, safePage * pageSize + pageSize),
    [filteredAndSorted, safePage],
  );

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const hasFilters = labelFilter !== 'ALL' || statusFilter !== 'ALL' || searchIp.trim().length > 0;
  const initialLoading = !lastSync && loading && sessions.length === 0;
  const selectedId = sessionDetail?.session.session_id;

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) return null;
    return sortDir === 'asc' ? <ArrowUp size={12} /> : <ArrowDown size={12} />;
  };

  const ariaSort = (field: SortField): 'ascending' | 'descending' | 'none' =>
    sortField !== field ? 'none' : sortDir === 'asc' ? 'ascending' : 'descending';

  return (
    <div>
      <div className="soc-page-header">
        <div>
          <h1 className="soc-title">Threat Detection &amp; Session Drill-Down</h1>
          <p className="soc-subtitle">
            Reconstructed honeypot sessions, 8-feature behavioral indicators, and uncalibrated ML classifications
          </p>
        </div>
      </div>

      <div className="soc-banner">
        <div>
          <div className="soc-banner-title">Model Decision Notice</div>
          <div className="soc-banner-desc">
            Machine learning scores represent Random Forest tree vote ratios (uncalibrated decision scores), NOT calibrated probabilities. Rule severity labels operate independently from ML class labels.
          </div>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="soc-toolbar-card">
        <div className="soc-toolbar-row">
          <div className="soc-toolbar-controls">
            <SearchInput
              value={searchIp}
              onChange={(v) => { onChangeSearchIp(v); setPage(0); }}
              placeholder="Filter loaded sessions by IP, session ID, or protocol…"
              ariaLabel="Filter loaded sessions"
            />
            <select
              className="soc-select"
              aria-label="Filter session status"
              value={statusFilter}
              onChange={(e) => { setStatusFilter(e.target.value as 'ALL' | 'active' | 'closed'); setPage(0); }}
            >
              <option value="ALL">All statuses</option>
              <option value="active">Active</option>
              <option value="closed">Closed</option>
            </select>
            <select
              className="soc-select"
              aria-label="Filter suggested session label"
              value={labelFilter}
              onChange={(e) => { onChangeLabelFilter(e.target.value); setPage(0); }}
            >
              <option value="ALL">All classifications</option>
              <option value="MALICIOUS">Malicious</option>
              <option value="SUSPICIOUS">Suspicious</option>
              <option value="BENIGN">Benign</option>
            </select>
          </div>
          <span className="soc-toolbar-meta">
            Showing {filteredAndSorted.length === 0 ? 0 : safePage * pageSize + 1}–{Math.min(filteredAndSorted.length, (safePage + 1) * pageSize)} of {filteredAndSorted.length} matching ({sessions.length} loaded)
          </span>
        </div>

        {hasFilters && (
          <div className="soc-chip-bar" aria-label="Active session filters">
            {statusFilter !== 'ALL' && (
              <span className="soc-filter-chip">
                <span>Status: {statusFilter}</span>
                <button type="button" aria-label="Remove status filter" onClick={() => { setStatusFilter('ALL'); setPage(0); }}><X size={12} /></button>
              </span>
            )}
            {labelFilter !== 'ALL' && (
              <span className="soc-filter-chip">
                <span>Class: {labelFilter}</span>
                <button type="button" aria-label="Remove classification filter" onClick={() => { onChangeLabelFilter('ALL'); setPage(0); }}><X size={12} /></button>
              </span>
            )}
            {searchIp.trim() && (
              <span className="soc-filter-chip">
                <span>Query: {sanitizeTelemetryText(searchIp.trim())}</span>
                <button type="button" aria-label="Remove search filter" onClick={() => { onChangeSearchIp(''); setPage(0); }}><X size={12} /></button>
              </span>
            )}
            <button
              type="button"
              className="session-link"
              style={{ fontSize: '12px' }}
              onClick={() => { setStatusFilter('ALL'); onChangeLabelFilter('ALL'); onChangeSearchIp(''); setPage(0); }}
            >
              Clear all filters
            </button>
          </div>
        )}
      </div>

      {/* Enterprise Sessions Table */}
      <div className="soc-ent-panel" style={{ marginBottom: '16px' }}>
        <div className="soc-ent-scroll">
          <table className="soc-ent-table">
            <thead>
              <tr>
                <th style={{ width: 36 }} aria-label="Expand features" />
                <th>Session ID</th>
                <th>Source IP</th>
                <th aria-sort={ariaSort('start_time')} className="soc-hide-tablet">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('start_time')}>
                    <span>Start Time (UTC)</span>{renderSortIcon('start_time')}
                  </button>
                </th>
                <th>Status</th>
                <th aria-sort={ariaSort('duration_sec')} className="num soc-hide-mobile">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('duration_sec')}>
                    <span>Duration</span>{renderSortIcon('duration_sec')}
                  </button>
                </th>
                <th aria-sort={ariaSort('login_attempts')} className="num soc-hide-mobile">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('login_attempts')}>
                    <span>Auth Probes</span>{renderSortIcon('login_attempts')}
                  </button>
                </th>
                <th aria-sort={ariaSort('commands_count')} className="num soc-hide-mobile">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('commands_count')}>
                    <span>Commands</span>{renderSortIcon('commands_count')}
                  </button>
                </th>
                <th>Classification</th>
                <th aria-sort={ariaSort('ml_score')} className="num soc-hide-tablet">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('ml_score')}>
                    <span>Uncal. Score</span>{renderSortIcon('ml_score')}
                  </button>
                </th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {initialLoading ? (
                <TableSkeleton columns={11} rows={6} />
              ) : visibleRows.length === 0 ? (
                <tr>
                  <td colSpan={11} style={{ padding: '28px 16px', textAlign: 'center', color: 'var(--ds-text-secondary)' }}>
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
                  const isSelected = selectedId === s.session_id;
                  const safeId = sanitizeTelemetryText(s.session_id);
                  const safeIp = sanitizeTelemetryText(s.source_ip);
                  return (
                    <React.Fragment key={s.session_id}>
                      <tr className={`soc-ent-row ${isSelected || isExpanded ? 'selected' : ''}`}>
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
                        <td className="mono">
                          <span className="soc-cell-inline">
                            <button
                              type="button"
                              className="session-link"
                              onClick={() => onSelectSession(s.session_id)}
                              aria-label={`Inspect session ${safeId}`}
                            >
                              {safeId}
                            </button>
                            <CopyButton value={safeId} label={`session ${safeId}`} />
                          </span>
                        </td>
                        <td className="mono">
                          <span className="soc-cell-inline">
                            <span>{safeIp}</span>
                            {safeIp !== '—' && <CopyButton value={safeIp} label={`IP ${safeIp}`} />}
                          </span>
                        </td>
                        <td className="mono soc-hide-tablet" style={{ color: 'var(--ds-text-secondary)', whiteSpace: 'nowrap' }}>
                          {formatUtcTimestamp(s.start_time)}
                        </td>
                        <td>
                          <SeverityBadge
                            label={s.status === 'active' ? 'Active' : 'Closed'}
                            variant={s.status === 'active' ? 'active' : 'neutral'}
                          />
                        </td>
                        <td className="mono num soc-hide-mobile">{s.duration_sec.toFixed(1)}s</td>
                        <td className="mono num soc-hide-mobile">{s.login_attempts}</td>
                        <td className="mono num soc-hide-mobile">{s.commands_count}</td>
                        <td>
                          <SeverityBadge
                            label={`${s.predicted_label || 'UNCLASSIFIED'}${s.ml_review_required === 1 ? ' · REVIEW' : ''}`}
                            variant={mlLabelToBadge(s.predicted_label)}
                          />
                        </td>
                        <td className="mono num soc-hide-tablet">
                          {s.ml_score !== null ? s.ml_score.toFixed(4) : 'N/A'}
                        </td>
                        <td>
                          <button type="button" className="viewer-button" onClick={() => onSelectSession(s.session_id)}>
                            Inspect
                          </button>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="soc-detail-tr">
                          <td colSpan={11}>
                            <dl className="soc-row-detail">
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
            <button type="button" className="viewer-button" disabled={safePage === 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>
              Previous
            </button>
            <button type="button" className="viewer-button" disabled={safePage + 1 >= pageCount} onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}>
              Next
            </button>
          </div>
        </div>
      </div>

      {/* Deep Session Inspector */}
      {sessionDetail && (
        <div className="soc-panel" style={{ borderColor: 'var(--ds-accent)' }}>
          <div className="soc-panel-header">
            <span className="soc-panel-title">Session Evidence Inspector: {sanitizeTelemetryText(sessionDetail.session.session_id)}</span>
            <button type="button" className="viewer-button" onClick={onCloseSessionDetail}>Close inspector</button>
          </div>

          <div className="soc-grid-equal" style={{ marginBottom: 14 }}>
            <div>
              <div style={{ fontSize: '12px', color: 'var(--ds-text-secondary)', marginBottom: 6 }}>Classification telemetry</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span>Suggested label:</span>
                <SeverityBadge
                  label={`${sessionDetail.session.predicted_label || 'UNCLASSIFIED'}${sessionDetail.session.ml_review_required === 1 ? ' · REVIEW REQUIRED' : ''}`}
                  variant={mlLabelToBadge(sessionDetail.session.predicted_label)}
                />
              </div>
              {sessionDetail.session.ml_review_required === 1 && (
                <p style={{ color: 'var(--ds-warning)', fontSize: '12.5px', marginTop: 6 }}>
                  Heuristic review flag: {sanitizeTelemetryText(sessionDetail.session.ml_review_reasons, 'Review evidence manually')}. Rule-based alerts remain independent.
                </p>
              )}
              <div style={{ marginTop: 6, fontSize: '13px' }}>
                Uncalibrated ML Score:{' '}
                <strong className="mono" style={{ color: 'var(--ds-info)' }}>
                  {sessionDetail.session.ml_score?.toFixed(4) ?? 'Not classified'}
                </strong>
              </div>
            </div>

            <div>
              <div style={{ fontSize: '12px', color: 'var(--ds-text-secondary)', marginBottom: 6 }}>Session metadata</div>
              <div>Source IP: <span className="mono">{sanitizeTelemetryText(sessionDetail.session.source_ip)}:{sessionDetail.session.source_port}</span></div>
              <div>Duration: <span className="mono">{sessionDetail.session.duration_sec.toFixed(2)}s</span></div>
              <div>Protocol / Sensor: <span className="mono">{sanitizeTelemetryText(sessionDetail.session.protocol)} · {sanitizeTelemetryText(sessionDetail.session.sensor)}</span></div>
            </div>
          </div>

          <AttackMappingPanel mapping={sessionDetail.attack_mapping} />

          <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--ds-text-secondary)', margin: '12px 0 8px' }}>
            Chronological session events ({sessionDetail.events.length})
          </div>
          <div className="soc-ent-scroll" style={{ maxHeight: 280 }}>
            <table className="soc-ent-table compact">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Timestamp (UTC)</th>
                  <th>Event Type</th>
                  <th className="num">Source Port</th>
                  <th>Sensor</th>
                </tr>
              </thead>
              <tbody>
                {sessionDetail.events.map((ev) => (
                  <tr key={ev.id} className="soc-ent-row">
                    <td className="mono">{ev.id}</td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>{formatUtcTimestamp(ev.timestamp)}</td>
                    <td className="mono">{sanitizeTelemetryText(ev.event_type)}</td>
                    <td className="mono num">{ev.source_port ?? '—'}</td>
                    <td className="mono">{sanitizeTelemetryText(ev.sensor)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
});
