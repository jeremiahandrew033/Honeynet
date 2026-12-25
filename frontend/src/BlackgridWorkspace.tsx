import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Bell,
  KeyRound,
  LayoutDashboard,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  Pause,
  Play,
  Radio,
  ShieldAlert,
  Terminal,
  Users,
  X,
} from 'lucide-react';
import { fetchDashboardSummary, type DashboardSummaryResponse } from './api';
import { AttackMappingPanel } from './AttackMappingPanel';
import { CircularMlGauge } from './MotionPrimitives';
import { AttackTimelineChart } from './AttackTimelineChart';
import { RankedBarChart } from './RankedBarChart';
import { chartPalette } from './chartTheme';
import { MetricCard } from './MetricCard';
import { CopyButton, SearchInput, SeverityBadge } from './TablePrimitives';
import { eventTime, newestSession, sessionStatus, workspaceTime } from './sessionTelemetry';
import { mlLabelToBadge, sanitizeTelemetryText } from './tableUtils';
import { SessionTerminalViewer, type CenterViewTab } from './SessionTerminalViewer';
import './Dashboard.css';
import './TechnicalWorkspace.css';
import type {
  AlertRecord,
  AttackerSummary,
  EventTypeDistribution,
  LiveEvent,
  OverviewData,
  SessionRecord,
  SessionDetail,
  SystemHealthData,
  TimelineBucket,
} from './types';

interface BlackgridWorkspaceProps {
  syncError: boolean;
  lastSync: string;
  overview: OverviewData | null;
  timeline?: TimelineBucket[];
  distribution?: EventTypeDistribution[];
  events: LiveEvent[];
  sessions: SessionRecord[];
  attackers: AttackerSummary[];
  alerts: AlertRecord[];
  healthData: SystemHealthData | null;
  sessionDetail: SessionDetail | null;
  onSelectSession: (sessionId: string) => void;
  onCloseSessionDetail: () => void;
  onNavigateTab?: (tabId: string, options?: { eventType?: string; labelFilter?: string; statusFilter?: string }) => void;
  isLivePaused: boolean;
  onToggleLivePause: () => void;
}

export const BlackgridWorkspace: React.FC<BlackgridWorkspaceProps> = ({
  syncError,
  lastSync,
  overview,
  timeline = [],
  distribution = [],
  events,
  sessions,
  attackers,
  alerts,
  healthData,
  sessionDetail: snapshot,
  onSelectSession,
  onCloseSessionDetail,
  onNavigateTab,
  isLivePaused,
  onToggleLivePause,
}) => {
  const [workspaceMode, setWorkspaceMode] = useState<'overview' | 'console'>(snapshot ? 'console' : 'overview');
  const [timeRange, setTimeRange] = useState<'15m' | '1h' | '6h' | '24h' | '7d'>('24h');
  const [summary, setSummary] = useState<DashboardSummaryResponse | null>(null);
  const [summaryError, setSummaryError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetchDashboardSummary(timeRange)
      .then(data => {
        if (!cancelled) {
          setSummary(data);
          setSummaryError(null);
        }
      })
      .catch(err => {
        if (!cancelled) {
          setSummaryError(err instanceof Error ? err.message : 'Summary unavailable');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [timeRange, lastSync, overview?.metrics.total_events, overview?.metrics.total_sessions]);

  useEffect(() => {
    if (workspaceMode !== 'console' || snapshot || sessions.length === 0) return;
    const active = sessions.find((s) => sessionStatus(s) === 'active');
    const target = active ?? sessions[0];
    if (target) {
      onSelectSession(target.session_id);
    }
  }, [workspaceMode, snapshot, sessions, onSelectSession]);
  const [centerExpanded, setCenterExpanded] = useState<boolean>(false);
  const [centerTab, setCenterTab] = useState<CenterViewTab>('terminal');
  const [leftCollapsed, setLeftCollapsed] = useState<boolean>(false);
  const [rightCollapsed, setRightCollapsed] = useState<boolean>(false);
  const [mobilePane, setMobilePane] = useState<'sessions' | 'center' | 'inspector'>(snapshot ? 'center' : 'sessions');
  const [sessionSearch, setSessionSearch] = useState<string>('');
  const [sessionFilter, setSessionFilter] = useState<'all' | 'active' | 'closed'>('all');
  const [highlightState, setHighlightState] = useState<{ sessionId: string | null; id: number | null }>({
    sessionId: null,
    id: null,
  });
  const [showAnalytics, setShowAnalytics] = useState<boolean>(true);

  const sessionDetail = snapshot && {
    ...snapshot,
    session: newestSession(snapshot.session, sessions),
  };
  const sessionId = sessionDetail?.session.session_id ?? null;
  const mapping = snapshot?.attack_mapping;
  const reviewMatches = !mapping?.review || mapping.review.session === sessionId;
  const highlightedEventId = highlightState.sessionId === sessionId ? highlightState.id : null;

  const handleSelectSessionLocal = (id: string) => {
    setHighlightState({ sessionId: null, id: null });
    setMobilePane('center');
    setWorkspaceMode('console');
    onSelectSession(id);
  };

  const handleSelectEvidence = (rawEventId: number) => {
    if (!Number.isSafeInteger(rawEventId)) return;
    setCenterTab('terminal');
    setMobilePane('center');
    setHighlightState({ sessionId, id: rawEventId });
  };

  const uniqueSensors = useMemo(
    () =>
      Array.from(
        new Set([
          ...sessions.map((s) => s.sensor).filter(Boolean),
          ...events.map((e) => e.sensor).filter(Boolean),
        ])
      ),
    [sessions, events]
  );

  // Stable session ordering: newest start_time first, tie-broken by session_id
  const filteredSessions = useMemo(() => {
    const q = sessionSearch.trim().toLowerCase();
    return [...sessions]
      .filter(s => sessionFilter === 'all' || sessionStatus(s) === sessionFilter)
      .filter((s) => {
        if (!q) return true;
        return (
          s.session_id.toLowerCase().includes(q) ||
          (s.source_ip ?? '').toLowerCase().includes(q) ||
          (s.sensor ?? '').toLowerCase().includes(q) ||
          (s.predicted_label ?? '').toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const cmp = (b.start_time ?? '').localeCompare(a.start_time ?? '');
        return cmp !== 0 ? cmp : b.session_id.localeCompare(a.session_id);
      });
  }, [sessions, sessionSearch, sessionFilter]);

  // Real ML classification counts
  const benignCount = sessions.filter((s) => s.predicted_label === 'BENIGN').length;
  const suspiciousCount = sessions.filter((s) => s.predicted_label === 'SUSPICIOUS').length;
  const maliciousCount = sessions.filter((s) => s.predicted_label === 'MALICIOUS').length;
  const unclassifiedCount = Math.max(0, sessions.length - benignCount - suspiciousCount - maliciousCount);

  // Real alert severity counts
  const critAlerts = alerts.filter((a) => a.severity === 'CRITICAL');
  const highAlerts = alerts.filter((a) => a.severity === 'HIGH');

  const topSourceItems = useMemo(
    () =>
      [...attackers]
        .sort((a, b) => b.total_login_attempts + b.total_commands - (a.total_login_attempts + a.total_commands))
        .slice(0, 6)
        .map((a) => ({
          key: a.source_ip,
          label: a.source_ip,
          value: a.total_login_attempts + a.total_commands,
          secondary: `${a.session_count} ${a.session_count === 1 ? 'session' : 'sessions'}`,
          color: chartPalette.primaryBlue,
          mono: true,
        })),
    [attackers]
  );

  const severityBarItems = useMemo(() => {
    const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, WARNING: 0, INFO: 0 };
    for (const a of alerts) {
      counts[a.severity] = (counts[a.severity] || 0) + 1;
    }
    return [
      { key: 'CRITICAL', label: 'Critical', value: counts.CRITICAL, color: chartPalette.critical },
      { key: 'HIGH', label: 'High', value: counts.HIGH, color: chartPalette.high },
      ...(counts.MEDIUM > 0 ? [{ key: 'MEDIUM', label: 'Medium', value: counts.MEDIUM, color: chartPalette.warning }] : []),
      { key: 'WARNING', label: 'Warning', value: counts.WARNING, color: chartPalette.warning },
      { key: 'INFO', label: 'Informational', value: counts.INFO, color: chartPalette.cyan },
    ];
  }, [alerts]);

  const eventDistItems = useMemo(
    () =>
      [...distribution]
        .sort((a, b) => b.count - a.count)
        .slice(0, 6)
        .map((d) => ({
          key: d.event_type,
          label: d.event_type,
          value: d.count,
          color: chartPalette.teal,
          mono: true,
        })),
    [distribution]
  );

  const initialLoading = !overview && !syncError;
  const pending = syncError ? 'Unavailable' : 'Loading…';
  const metrics = overview?.metrics;
  const flaggedTotal = metrics ? metrics.malicious_sessions + metrics.suspicious_sessions : null;
  const lastEvent = useMemo(() => {
    const times = events.map(event => eventTime(event?.timestamp)).filter(Number.isFinite);
    return times.length ? workspaceTime(new Date(Math.max(...times)).toISOString()) : null;
  }, [events]);
  const rows = healthData?.database.details;
  const health = healthData
    ? ([
        ['Database', healthData.database.status],
        ['Log source', healthData.ingestion.status],
        ['Classifier', healthData.ml_model.status],
        ['HMAC key', healthData.hmac_key.status],
        ['Sensor', healthData.container.status],
        ['Last ingestion sync', healthData.ingestion.last_synced ?? 'None'],
        ['Event rows', rows?.raw_events_count],
        ['Session rows', rows?.sessions_count],
        ['Alert rows', rows?.alerts_count],
        ['Observed sensors', uniqueSensors.join(', ') || 'None recorded'],
      ] as const)
    : [];

  const filteredTimeline = useMemo(() => {
    if (summary?.time_buckets?.length) {
      const bucketMs = summary.bucket_minutes * 60 * 1000;
      const parsedTimeline = timeline
        .map(b => ({ b, ms: eventTime(b.time_bucket) }))
        .filter(item => Number.isFinite(item.ms));

      return summary.time_buckets.map(tb => {
        const startMs = eventTime(tb.bucket_start);
        const endMs = startMs + bucketMs;
        const matching = parsedTimeline.filter(item => item.ms >= startMs && item.ms < endMs);
        return {
          time_bucket: tb.bucket_start,
          session_count: matching.reduce((acc, m) => acc + m.b.session_count, 0),
          malicious_count: matching.reduce((acc, m) => acc + m.b.malicious_count, 0),
          suspicious_count: matching.reduce((acc, m) => acc + m.b.suspicious_count, 0),
          benign_count: matching.reduce((acc, m) => acc + m.b.benign_count, 0),
        };
      });
    }
    if (!timeline.length) return timeline;
    const windowMs: Record<'15m' | '1h' | '6h' | '24h' | '7d', number> = {
      '15m': 15 * 60 * 1000,
      '1h': 60 * 60 * 1000,
      '6h': 6 * 60 * 60 * 1000,
      '24h': 24 * 60 * 60 * 1000,
      '7d': 7 * 24 * 60 * 60 * 1000,
    };
    const times = timeline.map(b => eventTime(b.time_bucket)).filter(Number.isFinite);
    if (!times.length) return timeline;
    const cutoff = Math.max(...times) - windowMs[timeRange];
    return timeline.filter(b => {
      const ms = eventTime(b.time_bucket);
      return !Number.isFinite(ms) || ms >= cutoff;
    });
  }, [summary, timeline, timeRange]);

  const prioritySessions = useMemo(() => {
    const rank = (s: SessionRecord) => {
      let score = 0;
      if (s.predicted_label === 'MALICIOUS') score += 1000;
      else if (s.predicted_label === 'SUSPICIOUS') score += 500;
      if (sessionStatus(s) === 'active') score += 200;
      score += Math.min(100, (s.commands_count || 0) * 10 + (s.login_attempts || 0) * 2);
      return score;
    };
    const reasonFor = (s: SessionRecord) => {
      const reasons: string[] = [];
      if (s.predicted_label === 'MALICIOUS' || s.predicted_label === 'SUSPICIOUS') {
        reasons.push(`${s.predicted_label} ML`);
      }
      if (sessionStatus(s) === 'active') reasons.push('Active');
      if (s.commands_count > 0) reasons.push(`${s.commands_count} cmd`);
      if (s.login_attempts > 0) reasons.push(`${s.login_attempts} auth`);
      return reasons.length > 0 ? reasons.join(' · ') : 'Recent telemetry';
    };
    return [...sessions]
      .sort((a, b) => rank(b) - rank(a) || (b.start_time ?? '').localeCompare(a.start_time ?? ''))
      .slice(0, 6)
      .map(s => ({ session: s, reason: reasonFor(s) }));
  }, [sessions]);

  const windowMetrics = summary?.window_metrics;
  const totalFailedAuth = windowMetrics?.failed_logins ?? sessions.reduce((acc, s) => acc + Math.max(0, (s.login_attempts || 0) - (s.login_successes || 0)), 0);
  const totalCommands = windowMetrics?.commands ?? sessions.reduce((acc, s) => acc + (s.commands_count || 0), 0);
  const observedSources = windowMetrics?.observed_sources ?? overview?.unique_attackers ?? 0;
  const windowAlerts = windowMetrics?.alerts ?? metrics?.total_alerts ?? 0;
  const windowFlagged = windowMetrics?.flagged_sessions ?? flaggedTotal ?? 0;

  const mapExpanded = centerExpanded && centerTab === 'topology';
  const workbenchClass = `tw-workbench${leftCollapsed || mapExpanded ? ' no-left' : ''}${rightCollapsed || mapExpanded ? ' no-right' : ''}${mapExpanded ? ' map-expanded' : ''}`;
  const status = sessionDetail && sessionStatus(sessionDetail.session);

  return (
    <div className="tw-workspace">
      {/* TOP: Investigation Header */}
      <header className="tw-header">
        <div className="tw-header-left">
          <div className="tw-title-row">
            <h1 className="tw-title">Technical Workspace</h1>
            {sessionDetail && (
              <>
                <span className="tw-session-pill">
                  <span>{sanitizeTelemetryText(sessionDetail.session.session_id)}</span>
                  <CopyButton value={sessionDetail.session.session_id} label="session ID" />
                </span>
                <SeverityBadge
                  variant={status === 'active' ? 'active' : 'neutral'}
                  label={status === 'active' ? 'Active' : status === 'closed' ? 'Closed' : 'Unknown'}
                />
              </>
            )}
          </div>
        </div>
        <div className="tw-header-right">
          <div className="tw-status-strip">
            <div>
              <span className={`tw-status-val ${syncError ? 'stale' : ''}`}>
                {syncError ? 'Sync interrupted' : isLivePaused ? 'Paused' : lastSync ? 'Last sync' : 'Waiting for telemetry'}
              </span>
              {lastSync && <time className="tw-status-val"> {lastSync}</time>}
            </div>
            {lastEvent && <span className="tw-last-event">Latest event · {lastEvent}</span>}
          </div>

          <div className="tw-header-actions">
            <div className="tw-center-tabs" role="tablist" aria-label="Workspace view mode">
              <button
                type="button"
                role="tab"
                aria-selected={workspaceMode === 'overview'}
                className={`tw-center-tab ${workspaceMode === 'overview' ? 'active' : ''}`}
                onClick={() => setWorkspaceMode('overview')}
              >
                <LayoutDashboard size={13} />
                <span>Overview</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={workspaceMode === 'console'}
                className={`tw-center-tab ${workspaceMode === 'console' ? 'active' : ''}`}
                onClick={() => setWorkspaceMode('console')}
              >
                <Terminal size={13} />
                <span>Live Console</span>
              </button>
            </div>
            {workspaceMode === 'overview' && (
              <select
                className="soc-select"
                aria-label="Activity time range"
                value={timeRange}
                onChange={e => setTimeRange(e.target.value as '15m' | '1h' | '6h' | '24h' | '7d')}
              >
                <option value="15m">15m</option>
                <option value="1h">1h</option>
                <option value="6h">6h</option>
                <option value="24h">24h</option>
                <option value="7d">7d</option>
              </select>
            )}
            <button
              type="button"
              className="tw-icon-btn"
              onClick={onToggleLivePause}
              aria-pressed={isLivePaused}
            >
              {isLivePaused ? <Play size={13} /> : <Pause size={13} />}
              <span>{isLivePaused ? 'Resume' : 'Pause'}</span>
            </button>
            {workspaceMode === 'console' && (
              <>
                <button
                  type="button"
                  className="tw-icon-btn tw-desktop-only"
                  onClick={() => setLeftCollapsed((v) => !v)}
                  disabled={mapExpanded}
                  aria-pressed={!mapExpanded && !leftCollapsed}
                  title={leftCollapsed ? 'Show Session Explorer' : 'Collapse Session Explorer'}
                >
                  {leftCollapsed ? <PanelLeftOpen size={13} /> : <PanelLeftClose size={13} />}
                  <span>Sessions</span>
                </button>
                <button
                  type="button"
                  className="tw-icon-btn tw-desktop-only"
                  onClick={() => setRightCollapsed((v) => !v)}
                  disabled={mapExpanded}
                  aria-pressed={!mapExpanded && !rightCollapsed}
                  title={rightCollapsed ? 'Show Intelligence Inspector' : 'Collapse Intelligence Inspector'}
                >
                  {rightCollapsed ? <PanelRightOpen size={13} /> : <PanelRightClose size={13} />}
                  <span>Inspector</span>
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      {/* SECTION B: Interactive Operational Metrics (Overview only) */}
      {workspaceMode === 'overview' && (
      <section className="soc-metrics-grid" aria-label="Operational posture">
        <MetricCard
          label="Active Sessions"
          value={metrics?.active_sessions?.toLocaleString()}
          context={metrics ? `${metrics.total_sessions.toLocaleString()} all-time total` : pending}
          icon={Radio}
          tone={metrics && metrics.active_sessions > 0 ? 'success' : 'default'}
          loading={initialLoading}
          onClick={onNavigateTab ? () => onNavigateTab('threat-detection', { statusFilter: 'active' }) : undefined}
        />
        <MetricCard
          label="Security Alerts"
          value={summary ? windowAlerts.toLocaleString() : metrics?.total_alerts?.toLocaleString()}
          context={summary ? `in ${timeRange} · ${metrics?.total_alerts?.toLocaleString() ?? 0} all-time` : pending}
          icon={Bell}
          tone={metrics && metrics.critical_alerts > 0 ? 'critical' : highAlerts.length > 0 ? 'warning' : 'default'}
          loading={initialLoading}
          onClick={onNavigateTab ? () => onNavigateTab('alerts') : undefined}
        />
        <MetricCard
          label="Suspicious & Malicious"
          value={summary ? windowFlagged.toLocaleString() : flaggedTotal?.toLocaleString()}
          context={summary ? `in ${timeRange} · ${flaggedTotal ?? 0} all-time` : pending}
          icon={ShieldAlert}
          tone={metrics && metrics.malicious_sessions > 0 ? 'info' : 'default'}
          loading={initialLoading}
          onClick={onNavigateTab ? () => onNavigateTab('threat-detection', { labelFilter: 'FLAGGED' }) : undefined}
        />
        <MetricCard
          label="Failed Auth Events"
          value={overview || summary ? totalFailedAuth.toLocaleString() : undefined}
          context={summary ? `in ${timeRange}` : 'Across loaded sessions'}
          icon={KeyRound}
          tone={totalFailedAuth > 0 ? 'warning' : 'default'}
          loading={initialLoading}
          onClick={onNavigateTab ? () => onNavigateTab('live-events', { eventType: 'cowrie.login.failed' }) : undefined}
        />
        <MetricCard
          label="Command Activity"
          value={overview || summary ? totalCommands.toLocaleString() : undefined}
          context={summary ? `in ${timeRange} · ${windowMetrics?.total_events.toLocaleString() ?? 0} events` : pending}
          icon={Terminal}
          tone="default"
          loading={initialLoading}
          onClick={onNavigateTab ? () => onNavigateTab('live-events', { eventType: 'cowrie.command.input' }) : undefined}
        />
        <MetricCard
          label="Observed Sources"
          value={overview || summary ? observedSources.toLocaleString() : undefined}
          context={summary ? `Distinct IPs in ${timeRange}` : 'Distinct source IPs'}
          icon={Users}
          tone="default"
          loading={initialLoading}
          onClick={onNavigateTab ? () => onNavigateTab('attackers') : undefined}
        />
      </section>
      )}

      {workspaceMode === 'overview' && (
        <div className="soc-dash-grid">
          <section className="soc-dash-panel soc-col-8" aria-label="Activity timeline">
            <div className="soc-dash-panel-head">
              <div>
                <h2>Activity Timeline ({timeRange})</h2>
                <p className="soc-dash-panel-sub">Session counts by classification across recorded UTC buckets.</p>
              </div>
            </div>
            <AttackTimelineChart timeline={filteredTimeline} loading={initialLoading} syncError={syncError} />
          </section>

          <section className="soc-dash-panel soc-col-4" aria-label="System readiness">
            <div className="soc-dash-panel-head">
              <div>
                <h2>System Readiness</h2>
                <p className="soc-dash-panel-sub">Verified telemetry, ML, and sensor posture.</p>
              </div>
            </div>
            <div className="soc-dash-list">
              {([
                [
                  'Database',
                  healthData?.database.status === 'Online' || healthData?.database.status === 'Available'
                    ? 'Healthy'
                    : healthData?.database.status ?? 'Unverified',
                ],
                [
                  'Log Ingestion',
                  healthData?.ingestion.status === 'Online' || healthData?.ingestion.status === 'Available'
                    ? (metrics && metrics.total_events > 0 ? 'Healthy' : 'Waiting for telemetry')
                    : healthData?.ingestion.status ?? 'Unverified',
                ],
                [
                  'ML Classifier',
                  healthData?.ml_model.status === 'Available' || healthData?.ml_model.status === 'Online'
                    ? 'Healthy'
                    : healthData?.ml_model.status ?? 'Unverified',
                ],
                [
                  'Sensor',
                  healthData?.container.status === 'Online'
                    ? 'Healthy'
                    : healthData?.container.status === 'Not monitored' || healthData?.container.status === 'Unavailable'
                      ? (metrics && metrics.total_sessions > 0 ? 'Historical activity' : 'Unverified')
                      : healthData?.container.status ?? 'Unverified',
                ],
              ] as const).map(([name, val]) => {
                const variant =
                  val === 'Healthy'
                    ? 'active'
                    : val === 'Available' || val === 'Waiting for telemetry'
                      ? 'low'
                      : val === 'Degraded' || val === 'Stale'
                        ? 'medium'
                        : val === 'Offline' || val === 'Error' || val === 'Failed'
                          ? 'critical'
                          : 'neutral';
                return (
                  <div key={name} className="soc-dash-row" style={{ cursor: 'default' }}>
                    <div className="soc-dash-row-top">
                      <span>{name}</span>
                      <SeverityBadge label={val} variant={variant} />
                    </div>
                  </div>
                );
              })}
              {summaryError && (
                <p className="soc-dash-panel-sub" style={{ color: 'var(--status-warning, #f59e0b)' }}>
                  Summary sync: {summaryError}
                </p>
              )}
              {onNavigateTab && (
                <div style={{ display: 'flex', gap: 8, marginTop: 6, flexWrap: 'wrap' }}>
                  <button type="button" className="viewer-button" onClick={() => onNavigateTab('control-center')}>Control Center</button>
                  <button type="button" className="viewer-button" onClick={() => onNavigateTab('system-health')}>System Health</button>
                </div>
              )}
            </div>
          </section>

          <section className="soc-dash-panel soc-col-7" aria-label="Priority investigations">
            <div className="soc-dash-panel-head">
              <div>
                <h2>Priority Investigations</h2>
                <p className="soc-dash-panel-sub">Ordered by ML label, active status, and command/auth volume.</p>
              </div>
            </div>
            <div className="soc-dash-list">
              {prioritySessions.map(({ session: s, reason }) => (
                <button key={s.session_id} type="button" className="soc-dash-row" onClick={() => handleSelectSessionLocal(s.session_id)}>
                  <div className="soc-dash-row-top">
                    <span className="mono" style={{ fontWeight: 600 }}>{sanitizeTelemetryText(s.source_ip, 'Unknown')} · {sanitizeTelemetryText(s.session_id)}</span>
                    <SeverityBadge variant={mlLabelToBadge(s.predicted_label)} label={s.predicted_label || 'UNCLASS.'} />
                  </div>
                  <div className="soc-dash-row-meta">
                    <span>{reason} · {s.duration_sec.toFixed(1)}s</span>
                    <span>{workspaceTime(s.end_time || s.start_time)}</span>
                  </div>
                </button>
              ))}
              {prioritySessions.length === 0 && (
                <p className="soc-dash-panel-sub" style={{ padding: '12px 0' }}>
                  {overview ? 'Waiting for activity — no sessions recorded yet.' : pending}
                </p>
              )}
            </div>
          </section>

          <section className="soc-dash-panel soc-col-5" aria-label="Live activity feed">
            <div className="soc-dash-panel-head">
              <div>
                <h2>Live Activity</h2>
                <p className="soc-dash-panel-sub">Latest recorded events (click any row to inspect).</p>
              </div>
              {onNavigateTab && (
                <button type="button" className="viewer-button" onClick={() => onNavigateTab('live-events')}>Full Log</button>
              )}
            </div>
            <div className="soc-dash-list">
              {events.slice(0, 8).map(ev => (
                <button key={ev.id} type="button" className="soc-dash-row" onClick={() => handleSelectSessionLocal(ev.session_id)}>
                  <div className="soc-dash-row-top">
                    <span className="mono" style={{ fontWeight: 600 }}>{sanitizeTelemetryText(ev.event_type)}</span>
                    <span className="mono" style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>{workspaceTime(ev.timestamp)}</span>
                  </div>
                  <div className="soc-dash-row-meta">
                    <span className="mono">{sanitizeTelemetryText(ev.source_ip, '—')}</span>
                    <span className="mono">{sanitizeTelemetryText(ev.session_id)}</span>
                  </div>
                </button>
              ))}
              {events.length === 0 && (
                <p className="soc-dash-panel-sub" style={{ padding: '12px 0' }}>
                  {overview ? 'No recent events recorded.' : pending}
                </p>
              )}
            </div>
          </section>
        </div>
      )}

      {workspaceMode === 'console' && (
      <>
      {/* Mobile / Tablet panel tabs */}
      <nav className="tw-mobile-tabs" aria-label="Workspace panels">
        <button
          type="button"
          className={`tw-mobile-tab ${mobilePane === 'sessions' ? 'active' : ''}`}
          aria-pressed={mobilePane === 'sessions'}
          onClick={() => setMobilePane('sessions')}
        >
          Sessions
        </button>
        <button
          type="button"
          className={`tw-mobile-tab ${mobilePane === 'center' ? 'active' : ''}`}
          aria-pressed={mobilePane === 'center'}
          onClick={() => setMobilePane('center')}
        >
          Investigation
        </button>
        <button
          type="button"
          className={`tw-mobile-tab ${mobilePane === 'inspector' ? 'active' : ''}`}
          aria-pressed={mobilePane === 'inspector'}
          onClick={() => setMobilePane('inspector')}
        >
          Inspector
        </button>
      </nav>

      {/* 3-Column Multi-Panel Investigation Workbench */}
      <div className={workbenchClass}>
        {/* LEFT: Session Explorer */}
        <aside
          className={`tw-pane tw-explorer ${mobilePane !== 'sessions' ? 'mobile-hidden' : ''}`}
          aria-label="Session Explorer"
        >
          <div className="tw-pane-head">
            <h2 className="tw-pane-title">Session Explorer</h2>
            <span className="tw-pane-count">{filteredSessions.length}</span>
          </div>

          <div className="tw-explorer-controls">
            <SearchInput
              value={sessionSearch}
              onChange={setSessionSearch}
              placeholder="Search IP, ID, sensor…"
              ariaLabel="Search sessions"
            />
            <div className="tw-filter-pills" role="group" aria-label="Filter sessions by status">
              {(['all', 'active', 'closed'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  className={`tw-filter-pill ${sessionFilter === f ? 'active' : ''}`}
                  aria-pressed={sessionFilter === f}
                  onClick={() => setSessionFilter(f)}
                >
                  {f === 'all' ? 'All' : f === 'active' ? 'Active' : 'Closed'}
                </button>
              ))}
            </div>
          </div>

          <div className="tw-session-list">
            {filteredSessions.map((s) => {
              const lifecycle = sessionStatus(s);
              const active = lifecycle === 'active';
              const selected = sessionId === s.session_id;
              return (
                <button
                  key={s.session_id}
                  type="button"
                  className="tw-session-item"
                  aria-pressed={selected}
                  onClick={() => handleSelectSessionLocal(s.session_id)}
                >
                  <div className="tw-session-item-top">
                    <span className="tw-session-ip">
                      <span
                        className={`tw-live-dot ${active ? 'active' : ''}`}
                        role="img" aria-label={lifecycle} title={lifecycle}
                      />
                      {sanitizeTelemetryText(s.source_ip, 'Unknown IP')}
                    </span>
                    <SeverityBadge
                      variant={mlLabelToBadge(s.predicted_label)}
                      label={s.predicted_label || 'UNCLASS.'}
                    />
                  </div>
                  <div className="tw-session-id">{sanitizeTelemetryText(s.session_id)}</div>
                  <div className="tw-session-meta">
                    <span>{s.commands_count} cmd · {s.login_attempts} auth</span>
                    <span>{workspaceTime(s.start_time).slice(-12)}</span>
                  </div>
                </button>
              );
            })}
            {filteredSessions.length === 0 && (
              <div style={{ padding: '18px 12px', textAlign: 'center', fontSize: 12, color: 'var(--ds-text-muted, #7C8DA3)' }}>
                {sessions.length ? 'No sessions match current filters.' : overview ? 'No sessions recorded yet.' : pending}
              </div>
            )}
          </div>
        </aside>

        {/* CENTER: Primary Investigation Area */}
        <SessionTerminalViewer
          key={sessionId}
          className={mobilePane !== 'center' ? 'mobile-hidden' : ''}
          sessionDetail={sessionDetail}
          sessions={sessions}
          globalEvents={events}
          onSelectSession={handleSelectSessionLocal}
          activeTab={centerTab}
          onChangeTab={(tab) => {
            setCenterTab(tab);
            setCenterExpanded(false);
          }}
          evidence={highlightedEventId === null ? null : highlightState}
          onClearHighlight={() => setHighlightState({ sessionId: null, id: null })}
          centerExpanded={centerExpanded}
          onToggleExpand={() => setCenterExpanded((v) => !v)}
          loading={initialLoading}
          syncError={syncError}
        />

        {/* RIGHT: Intelligence Inspector */}
        <aside
          tabIndex={-1}
          className={`tw-pane tw-inspector ${mobilePane !== 'inspector' ? 'mobile-hidden' : ''}`}
          aria-label="Intelligence Inspector"
        >
          <div className="tw-pane-head">
            <h2 className="tw-pane-title">
              <Terminal size={13} />
              <span>Intelligence Inspector</span>
            </h2>
            {sessionDetail && (
              <button
                type="button"
                className="tw-icon-btn"
                style={{ height: 24, padding: '0 6px' }}
                onClick={onCloseSessionDetail}
                aria-label="Close selected session"
                title="Clear selection"
              >
                <X size={13} />
              </button>
            )}
          </div>

          {!sessionDetail ? (
            <div className="tw-empty" style={{ minHeight: 260 }}>
              <p className="tw-empty-title">Inspector idle</p>
              <p className="tw-empty-sub">
                Select a session to view metadata, classification score, manual review flags, and ATT&amp;CK evidence.
              </p>
            </div>
          ) : (
            <div className="tw-inspector-body" key={sessionId}>
              <div className="tw-kv-group">
                <h3 className="tw-section-label">Session Metadata</h3>
                <div className="tw-kv-row">
                  <span>Session ID</span>
                  <span className="tw-kv-val mono">
                    <span className="tw-wrap-id">
                      {sanitizeTelemetryText(sessionDetail.session.session_id)}
                    </span>
                    <CopyButton value={sessionDetail.session.session_id} label="session ID" />
                  </span>
                </div>
                <div className="tw-kv-row">
                  <span>Source IP</span>
                  <span className="tw-kv-val mono">
                    {sanitizeTelemetryText(sessionDetail.session.source_ip)}:{sessionDetail.session.source_port}
                    <CopyButton value={sessionDetail.session.source_ip} label="source IP" />
                  </span>
                </div>
                <div className="tw-kv-row">
                  <span>Sensor / Proto</span>
                  <span className="tw-kv-val mono">
                    {sanitizeTelemetryText(sessionDetail.session.sensor)} / {sanitizeTelemetryText(sessionDetail.session.protocol)}
                  </span>
                </div>
                <div className="tw-kv-row">
                  <span>Start</span>
                  <span className="tw-kv-val mono">{workspaceTime(sessionDetail.session.start_time)}</span>
                </div>
                <div className="tw-kv-row">
                  <span>End</span>
                  <span className="tw-kv-val mono">
                    {status === 'active' ? 'Active' : sessionDetail.session.end_time ? workspaceTime(sessionDetail.session.end_time) : '—'}
                  </span>
                </div>
                {snapshot?.client_metadata?.client_version && (
                  <div className="tw-kv-row">
                    <span>SSH Client</span>
                    <span className="tw-kv-val mono">{sanitizeTelemetryText(snapshot.client_metadata.client_version)}</span>
                  </div>
                )}
                {snapshot?.client_metadata?.hassh && (
                  <div className="tw-kv-row">
                    <span>HASSH</span>
                    <span className="tw-kv-val mono">{sanitizeTelemetryText(snapshot.client_metadata.hassh)}</span>
                  </div>
                )}
                <div className="tw-kv-row">
                  <span>Duration</span>
                  <span className="tw-kv-val mono">{Number.isFinite(sessionDetail.session.duration_sec) ? sessionDetail.session.duration_sec.toFixed(1) + 's' : '—'}</span>
                </div>
                <div className="tw-kv-row">
                  <span>Counts</span>
                  <span className="tw-kv-val mono">
                    {sessionDetail.session.commands_count} cmd · {sessionDetail.session.login_attempts} auth · {sessionDetail.session.downloads_count} dl
                  </span>
                </div>
              </div>

              <div className="tw-kv-group">
                <h3 className="tw-section-label">Classification</h3>
                <div className="tw-kv-row">
                  <span>Label</span>
                  <SeverityBadge
                    variant={mlLabelToBadge(sessionDetail.session.predicted_label)}
                    label={
                      (sessionDetail.session.predicted_label || 'UNCLASSIFIED') +
                      (sessionDetail.session.ml_review_required === 1 ? ' · REVIEW' : '')
                    }
                  />
                </div>
                <div className="tw-kv-row">
                  <span>ML Score (uncal.)</span>
                  <span className="tw-kv-val mono">
                    {sessionDetail.session.ml_score != null && Number.isFinite(sessionDetail.session.ml_score) ? sessionDetail.session.ml_score.toFixed(4) : 'N/A'}
                  </span>
                </div>
                <div className="tw-kv-row">
                  <span>Indicators</span>
                  <span className="tw-kv-val" style={{ whiteSpace: 'normal', textAlign: 'right' }}>
                    {[
                      sessionDetail.session.has_root_attempt && 'Root attempt',
                      sessionDetail.session.has_recon_command && 'Reconnaissance',
                      sessionDetail.session.has_suspicious_tool && 'Suspicious tool',
                    ]
                      .filter(Boolean)
                      .join(' · ') || 'None flagged'}
                  </span>
                </div>
                {sessionDetail.session.ml_review_required === 1 && (
                  <div role="status" className="tw-review-warning">
                    Manual review required: {sanitizeTelemetryText(sessionDetail.session.ml_review_reasons, 'Model abstained.')}
                  </div>
                )}
              </div>

              {mapping && reviewMatches && (
                <div className="tw-snapshot">
                  <span>ATT&amp;CK findings reflect the evidence at selection.</span>
                  <button type="button" className="tw-icon-btn" onClick={() => handleSelectSessionLocal(sessionDetail.session.session_id)}>
                    Reload session
                  </button>
                </div>
              )}
              <AttackMappingPanel
                key={sessionDetail.session.session_id}
                mapping={reviewMatches ? mapping : undefined}
                onSelectEvidence={handleSelectEvidence}
                activeEvidenceId={highlightedEventId}
              />
            </div>
          )}
        </aside>
      </div>
      </>
      )}

      {/* Supporting Operational Metrics, Charts & Diagnostics (Preserved from Phases 4 & 5) */}
      <div className="tw-summary-heading">
        <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--ds-text-secondary, #94A3B8)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
          Operational Telemetry &amp; Diagnostics
        </span>
        <button
          type="button"
          className="tw-icon-btn"
          onClick={() => setShowAnalytics((v) => !v)}
          aria-expanded={showAnalytics}
        >
          {showAnalytics ? 'Collapse summary' : 'Expand summary'}
        </button>
      </div>

      {showAnalytics && (
        <div className="soc-dash">
          <section className="soc-metrics-grid" aria-label="Primary security metrics">
            <MetricCard
              label="Active Sessions"
              value={metrics?.active_sessions?.toLocaleString()}
              context={metrics ? `${metrics.total_sessions.toLocaleString()} total recorded sessions` : pending}
              icon={Radio}
              tone={metrics && metrics.active_sessions > 0 ? 'success' : 'default'}
              loading={initialLoading}
              definition="Currently open honeypot sessions vs historical recorded sessions."
            />
            <MetricCard
              label="Security Alerts"
              value={metrics?.total_alerts?.toLocaleString()}
              context={metrics ? `${metrics.critical_alerts} critical · ${highAlerts.length} high in queue` : pending}
              icon={Bell}
              tone={metrics && metrics.critical_alerts > 0 ? 'critical' : highAlerts.length > 0 ? 'warning' : 'default'}
              loading={initialLoading}
              definition="Deduplicated rule and ML alerts requiring analyst review."
            />
            <MetricCard
              label="Flagged Sessions"
              value={flaggedTotal?.toLocaleString()}
              context={metrics ? `${metrics.malicious_sessions} malicious · ${metrics.suspicious_sessions} suspicious` : pending}
              icon={ShieldAlert}
              tone={metrics && metrics.malicious_sessions > 0 ? 'info' : 'default'}
              loading={initialLoading}
              definition="Sessions flagged by behavioral rules or uncalibrated ML scores (not confirmed attacks)."
            />
            <MetricCard
              label="Recorded Events"
              value={metrics?.total_events?.toLocaleString()}
              context={overview ? `${overview.unique_attackers.toLocaleString()} unique source IPs` : pending}
              icon={Activity}
              tone="default"
              loading={initialLoading}
              definition="Total sanitized telemetry events ingested across observed source IPs."
            />
          </section>

          <div className="soc-dash-grid">
            <section className="soc-dash-panel soc-col-12" aria-label="Session activity timeline">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>Session Activity Timeline</h2>
                  <p className="soc-dash-panel-sub">
                    Chronological session counts by classification across recorded time buckets (unsmoothed discrete counts).
                  </p>
                </div>
                {onNavigateTab && (
                  <button type="button" className="viewer-button" onClick={() => onNavigateTab('alerts')}>
                    Alerts queue ({critAlerts.length} crit)
                  </button>
                )}
              </div>
              <AttackTimelineChart timeline={timeline} loading={initialLoading} syncError={syncError} />
            </section>

            <section className="soc-dash-panel soc-col-4-eq" aria-label="Session classifications">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>Session Classifications</h2>
                  <p className="soc-dash-panel-sub">Uncalibrated Random Forest distribution across loaded sessions.</p>
                </div>
              </div>
              {!overview || !sessions.length ? (
                <p className="soc-dash-panel-sub">{overview ? 'No sessions to classify.' : pending}</p>
              ) : (
                <CircularMlGauge
                  benign={benignCount}
                  suspicious={suspiciousCount}
                  malicious={maliciousCount}
                  unclassified={unclassifiedCount}
                />
              )}
            </section>

            <section className="soc-dash-panel soc-col-4-eq" aria-label="Top observed source IPs">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>Top Observed Source IPs</h2>
                  <p className="soc-dash-panel-sub">Ranked by login probes + commands (observation count, not confirmed attack attribution).</p>
                </div>
              </div>
              <RankedBarChart items={topSourceItems} emptyMessage={overview ? 'No source IPs recorded.' : pending} ariaLabel="Top observed source IPs" />
            </section>

            <section className="soc-dash-panel soc-col-4-eq" aria-label="Alert severity and event distribution">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>Alert Severity &amp; Event Types</h2>
                  <p className="soc-dash-panel-sub">Recorded alert severity counts and top Cowrie protocol events.</p>
                </div>
              </div>
              <RankedBarChart items={severityBarItems} emptyMessage={overview ? 'No alerts recorded.' : pending} ariaLabel="Alert severity distribution" />
              {eventDistItems.length > 0 && (
                <div style={{ marginTop: 8, paddingTop: 10, borderTop: '1px solid var(--ds-border, #252D38)' }}>
                  <RankedBarChart items={eventDistItems} emptyMessage="" ariaLabel="Top Cowrie event types" />
                </div>
              )}
            </section>

            <section className="soc-dash-panel soc-col-12" aria-label="System diagnostics">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>Sensor &amp; Pipeline Diagnostics</h2>
                  <p className="soc-dash-panel-sub">{healthData?.container.note || 'Backend connectivity and telemetry store status.'}</p>
                </div>
              </div>
              {!healthData ? (
                <p className="soc-dash-panel-sub">{syncError ? 'Diagnostics unavailable' : 'Checking diagnostics…'}</p>
              ) : (
                <dl className="soc-health-dl">
                  {health.map(([name, value]) => (
                    <div key={name}>
                      <dt>{name}</dt>
                      <dd>{String(value ?? '—')}</dd>
                    </div>
                  ))}
                </dl>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
};
