import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  ChevronDown,
  Download,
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
import { summaryBucketsToTimeline } from './telemetryMetrics';
import type { TimeWindowFilter } from './types';
import { AttackMappingPanel } from './AttackMappingPanel';
import { AttackTimelineChart } from './AttackTimelineChart';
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
  onNavigateTab?: (
    tabId: string,
    options?: {
      eventType?: string;
      labelFilter?: string;
      statusFilter?: string;
      timeWindow?: TimeWindowFilter | null;
    },
  ) => void;
  isLivePaused: boolean;
  onToggleLivePause: () => void;
}

const EVENT_LABELS: Record<string, string> = {
  'cowrie.session.connect': 'Session connected',
  'cowrie.session.closed': 'Session closed',
  'cowrie.login.failed': 'Authentication failed',
  'cowrie.login.success': 'Authentication succeeded',
  'cowrie.command.input': 'Command executed',
  'cowrie.command.failed': 'Command failed',
  'cowrie.session.file_download': 'File download',
  'cowrie.session.file_upload': 'File upload',
  'cowrie.client.version': 'SSH client banner',
  'cowrie.client.kex': 'SSH key exchange',
  'cowrie.direct-tcpip.request': 'Port forward request',
};

function formatEventLabel(eventType: string): string {
  return EVENT_LABELS[eventType] ?? sanitizeTelemetryText(eventType);
}

function classifyObservedAddress(ip: string | null | undefined): string | null {
  if (!ip) return null;
  if (ip === '127.0.0.1' || ip === '::1') return 'Loopback';
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip) || ip.startsWith('10.') || ip.startsWith('192.168.')) {
    return 'Bridge / private';
  }
  return null;
}

function formatReviewReason(raw: string | null | undefined): string {
  if (!raw) return 'This session was flagged for manual analyst review.';
  const lower = raw.toLowerCase();
  if (lower.includes('outside_training_range')) {
    return "This session contains characteristics outside the model's training range. Its classification may be less reliable.";
  }
  if (lower.includes('low_confidence') || lower.includes('uncertain')) {
    return 'Model tree votes were split near the decision boundary. Manual inspection is recommended.';
  }
  return 'This session triggered a manual review policy. Inspect the underlying evidence below.';
}

function eventCategoryIcon(eventType: string) {
  if (eventType.startsWith('cowrie.login.')) return KeyRound;
  if (eventType.startsWith('cowrie.command.')) return Terminal;
  if (eventType.includes('file_')) return Download;
  if (eventType.startsWith('cowrie.session.')) return Radio;
  return Activity;
}

export const BlackgridWorkspace: React.FC<BlackgridWorkspaceProps> = ({
  syncError,
  lastSync,
  overview,
  timeline = [],
  events,
  sessions,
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

  const autoSelectedRef = useRef<boolean>(Boolean(snapshot));

  useEffect(() => {
    if (snapshot) {
      autoSelectedRef.current = true;
      return;
    }
    if (workspaceMode !== 'console' || autoSelectedRef.current || sessions.length === 0) return;
    autoSelectedRef.current = true;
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
  const [leftWidth, setLeftWidth] = useState<number>(268);
  const [rightWidth, setRightWidth] = useState<number>(336);
  const [mobilePane, setMobilePane] = useState<'sessions' | 'center' | 'inspector'>(snapshot ? 'center' : 'sessions');
  const [sessionSearch, setSessionSearch] = useState<string>('');
  const [sessionFilter, setSessionFilter] = useState<'all' | 'active' | 'closed'>('all');
  const [classFilter, setClassFilter] = useState<'all' | 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN'>('all');
  const [highlightState, setHighlightState] = useState<{ sessionId: string | null; id: number | null }>({
    sessionId: null,
    id: null,
  });
  const workbenchRef = useRef<HTMLDivElement>(null);

  const sessionDetail = snapshot && {
    ...snapshot,
    session: newestSession(snapshot.session, sessions),
  };
  const sessionId = sessionDetail?.session.session_id ?? null;
  const mapping = snapshot?.attack_mapping;
  const reviewMatches = !mapping?.review || mapping.review.session === sessionId;
  const highlightedEventId = highlightState.sessionId === sessionId ? highlightState.id : null;

  const handleSelectSessionLocal = (id: string) => {
    autoSelectedRef.current = true;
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

  const startResize = (side: 'left' | 'right', e: React.MouseEvent<HTMLButtonElement>) => {
    e.preventDefault();
    const startX = e.clientX;
    const startVal = side === 'left' ? leftWidth : rightWidth;
    const onMove = (moveEvt: MouseEvent) => {
      const delta = moveEvt.clientX - startX;
      if (side === 'left') {
        setLeftWidth(Math.min(360, Math.max(220, startVal + delta)));
      } else {
        setRightWidth(Math.min(440, Math.max(260, startVal - delta)));
      }
    };
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  // Stable session ordering: active first, then newest start_time, tie-broken by session_id
  const filteredSessions = useMemo(() => {
    const q = sessionSearch.trim().toLowerCase();
    return [...sessions]
      .filter(s => sessionFilter === 'all' || sessionStatus(s) === sessionFilter)
      .filter(s => classFilter === 'all' || s.predicted_label === classFilter)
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
  }, [sessions, sessionSearch, sessionFilter, classFilter]);

  const highAlerts = alerts.filter((a) => a.severity === 'HIGH');
  const criticalAlerts = alerts.filter((a) => a.severity === 'CRITICAL');

  const initialLoading = !overview && !syncError;
  const pending = syncError ? 'Unavailable' : 'Loading…';
  const metrics = overview?.metrics;
  const flaggedTotal = metrics ? metrics.malicious_sessions + metrics.suspicious_sessions : null;
  const lastEvent = useMemo(() => {
    const times = events.map(event => eventTime(event?.timestamp)).filter(Number.isFinite);
    return times.length ? workspaceTime(new Date(Math.max(...times)).toISOString()) : null;
  }, [events]);

  const filteredTimeline = useMemo(() => {
    if (summary?.time_buckets?.length) {
      return summaryBucketsToTimeline(summary.time_buckets);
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
      if (s.ml_review_required === 1) score += 250;
      if (sessionStatus(s) === 'active') score += 200;
      score += Math.min(100, (s.commands_count || 0) * 10 + (s.login_attempts || 0) * 2);
      return score;
    };
    const reasonFor = (s: SessionRecord) => {
      const reasons: string[] = [];
      if (s.commands_count > 0) reasons.push('Command execution observed');
      if (s.downloads_count > 0) reasons.push('File transfer activity');
      if (s.login_attempts > 1) reasons.push('Repeated authentication probes');
      if (s.ml_review_required === 1) reasons.push('Classification requires review');
      if (reasons.length === 0) {
        if (s.predicted_label === 'MALICIOUS' || s.predicted_label === 'SUSPICIOUS') {
          reasons.push(`${s.predicted_label} ML classification`);
        } else if (sessionStatus(s) === 'active') {
          reasons.push('Active connection');
        } else {
          reasons.push('Connection telemetry');
        }
      }
      return reasons.slice(0, 2).join(' · ');
    };
    return [...sessions]
      .sort((a, b) => rank(b) - rank(a) || (b.start_time ?? '').localeCompare(a.start_time ?? ''))
      .slice(0, 5)
      .map(s => ({ session: s, reason: reasonFor(s) }));
  }, [sessions]);

  const windowMetrics = summary?.window_metrics;
  const totalFailedAuth = windowMetrics?.failed_logins ?? sessions.reduce((acc, s) => acc + Math.max(0, (s.login_attempts || 0) - (s.login_successes || 0)), 0);
  const totalCommands = windowMetrics?.commands ?? events.filter(e => e.event_type === 'cowrie.command.input').length;
  const commandFailures = windowMetrics?.command_failures ?? 0;
  const commandEventsTotal = windowMetrics?.command_events ?? totalCommands;
  const commandNavEventType =
    windowMetrics && totalCommands > 0 && commandEventsTotal > totalCommands && totalCommands + commandFailures === commandEventsTotal
      ? 'cowrie.command.input'
      : 'COMMAND_ACTIVITY';
  const observedSources = windowMetrics?.observed_sources ?? overview?.unique_attackers ?? 0;
  const windowAlerts = windowMetrics?.alerts ?? metrics?.total_alerts ?? 0;
  const windowFlagged = windowMetrics?.flagged_sessions ?? flaggedTotal ?? 0;

  const getWindowFilter = (): TimeWindowFilter => {
    if (summary && summary.range === timeRange) {
      return { range: timeRange, from: summary.window_start, to: summary.window_end };
    }
    const mins: Record<'15m' | '1h' | '6h' | '24h' | '7d', number> = {
      '15m': 15,
      '1h': 60,
      '6h': 360,
      '24h': 1440,
      '7d': 10080,
    };
    const end = new Date();
    const start = new Date(end.getTime() - mins[timeRange] * 60_000);
    return { range: timeRange, from: start.toISOString(), to: end.toISOString() };
  };

  const mapExpanded = centerExpanded && centerTab === 'topology';
  const workbenchClass = `tw-workbench${leftCollapsed || mapExpanded ? ' no-left' : ''}${rightCollapsed || mapExpanded ? ' no-right' : ''}${mapExpanded ? ' map-expanded' : ''}`;
  const status = sessionDetail && sessionStatus(sessionDetail.session);
  const observedAddrNote = sessionDetail ? classifyObservedAddress(sessionDetail.session.source_ip) : null;

  return (
    <div className="tw-workspace">
      {/* Workspace Toolbar */}
      <header className="tw-header">
        <div className="tw-header-left">
          <div className="tw-title-row">
            <h1 className="tw-title">Technical Workspace</h1>
            {workspaceMode === 'console' && sessionDetail && (
              <>
                <span className="tw-session-pill" title={sessionDetail.session.session_id}>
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
                {syncError ? 'Sync interrupted' : isLivePaused ? 'Paused' : lastSync ? 'Synced' : 'Waiting for telemetry'}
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

      {/* OVERVIEW MODE */}
      {workspaceMode === 'overview' && (
        <>
          {/* Row 1: Unified Segmented Operational Metrics Strip */}
          <section className="soc-metrics-strip" aria-label="Operational posture">
            <MetricCard
              label="Active Sessions"
              value={metrics?.active_sessions?.toLocaleString()}
              context={
                !metrics
                  ? pending
                  : metrics.active_sessions > 0
                    ? `Point-in-time · ${metrics.total_sessions.toLocaleString()} all-time`
                    : metrics.total_sessions > 0
                      ? `No active connections · ${metrics.total_sessions.toLocaleString()} historical`
                      : 'No active connections'
              }
              icon={Radio}
              tone={metrics && metrics.active_sessions > 0 ? 'success' : 'default'}
              loading={initialLoading}
              onClick={onNavigateTab ? () => onNavigateTab('threat-detection', { statusFilter: 'active', timeWindow: null }) : undefined}
            />
            <MetricCard
              label="Security Alerts"
              value={summary ? windowAlerts.toLocaleString() : metrics?.total_alerts?.toLocaleString()}
              context={
                !summary && !metrics
                  ? pending
                  : windowAlerts > 0
                    ? `in ${timeRange} · ${criticalAlerts.length} crit all-time`
                    : (metrics?.total_alerts ?? 0) > 0
                      ? `${metrics?.total_alerts.toLocaleString()} recorded historically`
                      : `No alerts in ${timeRange}`
              }
              icon={Bell}
              tone={criticalAlerts.length > 0 ? 'critical' : highAlerts.length > 0 ? 'warning' : 'default'}
              loading={initialLoading}
              onClick={onNavigateTab ? () => onNavigateTab('alerts', { timeWindow: getWindowFilter() }) : undefined}
            />
            <MetricCard
              label="Suspicious & Malicious"
              value={summary ? windowFlagged.toLocaleString() : flaggedTotal?.toLocaleString()}
              context={
                !summary && flaggedTotal === null
                  ? pending
                  : windowFlagged > 0
                    ? `in ${timeRange} · ${flaggedTotal ?? 0} all-time`
                    : (flaggedTotal ?? 0) > 0
                      ? `${flaggedTotal?.toLocaleString()} recorded historically`
                      : `No flagged sessions in ${timeRange}`
              }
              icon={ShieldAlert}
              tone={metrics && metrics.malicious_sessions > 0 ? 'info' : 'default'}
              loading={initialLoading}
              onClick={onNavigateTab ? () => onNavigateTab('threat-detection', { labelFilter: 'FLAGGED', timeWindow: getWindowFilter() }) : undefined}
            />
            <MetricCard
              label="Failed Authentication"
              value={overview || summary ? totalFailedAuth.toLocaleString() : undefined}
              context={
                !overview && !summary
                  ? pending
                  : totalFailedAuth > 0
                    ? `in ${timeRange}`
                    : `No failed logins in ${timeRange}`
              }
              icon={KeyRound}
              tone={totalFailedAuth > 0 ? 'warning' : 'default'}
              loading={initialLoading}
              onClick={onNavigateTab ? () => onNavigateTab('live-events', { eventType: 'cowrie.login.failed', timeWindow: getWindowFilter() }) : undefined}
            />
            <MetricCard
              label="Command Activity"
              value={overview || summary ? totalCommands.toLocaleString() : undefined}
              context={
                !summary && !overview
                  ? pending
                  : totalCommands > 0
                    ? `in ${timeRange}${commandFailures > 0 ? ` · ${commandFailures.toLocaleString()} failed` : ''}`
                    : `No commands in ${timeRange}`
              }
              icon={Terminal}
              tone="default"
              loading={initialLoading}
              onClick={onNavigateTab ? () => onNavigateTab('live-events', { eventType: commandNavEventType, timeWindow: getWindowFilter() }) : undefined}
            />
            <MetricCard
              label="Observed Sources"
              value={overview || summary ? observedSources.toLocaleString() : undefined}
              context={
                !overview && !summary
                  ? pending
                  : observedSources > 0
                    ? `Distinct IPs in ${timeRange}`
                    : `No distinct IPs in ${timeRange}`
              }
              icon={Users}
              tone="default"
              loading={initialLoading}
              onClick={onNavigateTab ? () => onNavigateTab('attackers', { timeWindow: getWindowFilter() }) : undefined}
            />
          </section>

          <div className="soc-dash-grid">
            {/* Row 2: Activity Timeline (~65%) + Priority Investigations (~35%) */}
            <section className="soc-dash-panel soc-col-8" aria-label="Activity timeline">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>Activity Timeline ({timeRange})</h2>
                  <p className="soc-dash-panel-sub">Discrete session counts per UTC interval by classification.</p>
                </div>
              </div>
              <AttackTimelineChart timeline={filteredTimeline} loading={initialLoading} syncError={syncError} />
            </section>

            <section className="soc-dash-panel soc-col-4" aria-label="Priority investigations">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>Priority Investigations</h2>
                  <p className="soc-dash-panel-sub">Historical &amp; active sessions ranked by risk and evidence.</p>
                </div>
                {onNavigateTab && (
                  <button type="button" className="viewer-button" onClick={() => onNavigateTab('threat-detection')}>All</button>
                )}
              </div>
              <div className="soc-dash-list">
                {prioritySessions.map(({ session: s, reason }) => (
                  <button key={s.session_id} type="button" className="soc-dash-row" onClick={() => handleSelectSessionLocal(s.session_id)}>
                    <div className="soc-dash-row-top">
                      <span className="mono" style={{ fontWeight: 600 }} title={s.session_id}>
                        {sanitizeTelemetryText(s.session_id).slice(0, 12)} · {sanitizeTelemetryText(s.source_ip, 'Unknown')}
                      </span>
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

            {/* Row 3: Live Activity (7 cols) + Compact System Readiness (5 cols) */}
            <section className="soc-dash-panel soc-col-7" aria-label="Live activity feed">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>Live Activity</h2>
                  <p className="soc-dash-panel-sub">Chronological telemetry stream (click any event to inspect session).</p>
                </div>
                {onNavigateTab && (
                  <button type="button" className="viewer-button" onClick={() => onNavigateTab('live-events')}>Full Log</button>
                )}
              </div>
              <div className="soc-dash-list">
                {events.slice(0, 7).map(ev => {
                  const EvIcon = eventCategoryIcon(ev.event_type);
                  return (
                    <button
                      key={ev.id}
                      type="button"
                      className="soc-dash-row"
                      onClick={() => handleSelectSessionLocal(ev.session_id)}
                      title={ev.event_type}
                    >
                      <div className="soc-dash-row-top">
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontWeight: 600 }}>
                          <EvIcon size={13} aria-hidden="true" style={{ color: 'var(--ds-accent)' }} />
                          <span>{formatEventLabel(ev.event_type)}</span>
                        </span>
                        <span className="mono" style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>{workspaceTime(ev.timestamp)}</span>
                      </div>
                      <div className="soc-dash-row-meta">
                        <span className="mono">{sanitizeTelemetryText(ev.source_ip, '—')}</span>
                        <span className="mono">{sanitizeTelemetryText(ev.session_id)}</span>
                      </div>
                    </button>
                  );
                })}
                {events.length === 0 && (
                  <p className="soc-dash-panel-sub" style={{ padding: '12px 0' }}>
                    {overview ? 'No recent events recorded.' : pending}
                  </p>
                )}
              </div>
            </section>

            <section className="soc-dash-panel soc-col-5" aria-label="System readiness">
              <div className="soc-dash-panel-head">
                <div>
                  <h2>System Readiness</h2>
                  <p className="soc-dash-panel-sub">Infrastructure health and telemetry freshness.</p>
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
                      ? (metrics && metrics.total_events > 0 ? 'Healthy' : 'Waiting for activity')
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
                        ? (metrics && metrics.total_sessions > 0 ? 'Historical activity' : 'Not monitored')
                        : healthData?.container.status ?? 'Unverified',
                  ],
                ] as const).map(([name, val]) => {
                  const variant =
                    val === 'Healthy'
                      ? 'active'
                      : val === 'Available' || val === 'Waiting for activity'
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
                  <p className="soc-dash-panel-sub" style={{ color: 'var(--ds-warning)' }}>
                    Summary sync: {summaryError}
                  </p>
                )}
                {onNavigateTab && (
                  <div style={{ display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap' }}>
                    <button type="button" className="viewer-button" onClick={() => onNavigateTab('control-center')}>Control Center</button>
                    <button type="button" className="viewer-button" onClick={() => onNavigateTab('system-health')}>System Health</button>
                  </div>
                )}
              </div>
            </section>
          </div>
        </>
      )}

      {/* LIVE CONSOLE MODE */}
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
              Evidence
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
          <div
            ref={workbenchRef}
            className={workbenchClass}
            style={{ '--tw-left-w': `${leftWidth}px`, '--tw-right-w': `${rightWidth}px` } as React.CSSProperties}
          >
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
                  placeholder="Search ID, IP, sensor…"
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
                <select
                  className="soc-select"
                  aria-label="Filter sessions by classification"
                  value={classFilter}
                  onChange={(e) => setClassFilter(e.target.value as 'all' | 'MALICIOUS' | 'SUSPICIOUS' | 'BENIGN')}
                  style={{ height: 30, padding: '0 8px', fontSize: 12 }}
                >
                  <option value="all">All classifications</option>
                  <option value="MALICIOUS">Malicious</option>
                  <option value="SUSPICIOUS">Suspicious</option>
                  <option value="BENIGN">Benign</option>
                </select>
              </div>

              <div className="tw-session-list">
                {filteredSessions.map((s) => {
                  const lifecycle = sessionStatus(s);
                  const active = lifecycle === 'active';
                  const selected = sessionId === s.session_id;
                  const ipTag = classifyObservedAddress(s.source_ip);
                  return (
                    <button
                      key={s.session_id}
                      type="button"
                      className="tw-session-item"
                      aria-pressed={selected}
                      onClick={() => handleSelectSessionLocal(s.session_id)}
                      title={`${s.session_id} · ${sanitizeTelemetryText(s.source_ip, 'Unknown IP')}`}
                    >
                      <div className="tw-session-item-top">
                        <span className="tw-session-ip">
                          <span
                            className={`tw-live-dot ${active ? 'active' : ''}`}
                            role="img" aria-label={lifecycle} title={lifecycle}
                          />
                          {sanitizeTelemetryText(s.session_id).slice(0, 12)}
                        </span>
                        <SeverityBadge
                          variant={mlLabelToBadge(s.predicted_label)}
                          label={s.predicted_label || 'UNCLASS.'}
                        />
                      </div>
                      <div className="tw-session-id">
                        {sanitizeTelemetryText(s.source_ip, 'Unknown IP')}
                        {ipTag ? ` (${ipTag})` : ''}
                      </div>
                      <div className="tw-session-meta">
                        <span>
                          {s.commands_count} cmd · {s.login_attempts} auth
                          {s.downloads_count > 0 ? ` · ${s.downloads_count} dl` : ''}
                        </span>
                        <span>{workspaceTime(s.start_time).slice(-12)}</span>
                      </div>
                    </button>
                  );
                })}
                {filteredSessions.length === 0 && (
                  <div style={{ padding: '18px 12px', textAlign: 'center', fontSize: 12, color: 'var(--ds-text-muted)' }}>
                    {sessions.length ? 'No sessions match current filters.' : overview ? 'No sessions recorded yet.' : pending}
                  </div>
                )}
              </div>
            </aside>

            <button
              type="button"
              className="tw-resizer tw-resizer-left"
              aria-label="Resize Session Explorer"
              onMouseDown={(e) => startResize('left', e)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowLeft') setLeftWidth((w) => Math.max(220, w - 16));
                if (e.key === 'ArrowRight') setLeftWidth((w) => Math.min(360, w + 16));
              }}
            />

            {/* CENTER: Primary Session Evidence */}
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

            <button
              type="button"
              className="tw-resizer tw-resizer-right"
              aria-label="Resize Intelligence Inspector"
              onMouseDown={(e) => startResize('right', e)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowLeft') setRightWidth((w) => Math.min(440, w + 16));
                if (e.key === 'ArrowRight') setRightWidth((w) => Math.max(260, w - 16));
              }}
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
                    Select a session to view metadata, classification support, review status, and ATT&amp;CK evidence.
                  </p>
                </div>
              ) : (
                <div className="tw-inspector-body" key={sessionId}>
                  {/* 1. Session Summary */}
                  <details className="tw-inspector-details" open>
                    <summary>
                      <span>1. Session Summary</span>
                      <ChevronDown size={13} aria-hidden="true" />
                    </summary>
                    <div className="tw-inspector-details-body">
                      <div className="tw-kv-row">
                        <span>Session ID</span>
                        <span className="tw-kv-val mono">
                          <span className="tw-wrap-id">{sanitizeTelemetryText(sessionDetail.session.session_id)}</span>
                          <CopyButton value={sessionDetail.session.session_id} label="session ID" />
                        </span>
                      </div>
                      <div className="tw-kv-row">
                        <span>Lifecycle</span>
                        <span className="tw-kv-val mono">
                          {status === 'active' ? 'Active' : sessionDetail.session.end_time ? `Closed · ${workspaceTime(sessionDetail.session.end_time)}` : 'Closed'}
                        </span>
                      </div>
                      <div className="tw-kv-row">
                        <span>Start</span>
                        <span className="tw-kv-val mono">{workspaceTime(sessionDetail.session.start_time)}</span>
                      </div>
                      <div className="tw-kv-row">
                        <span>Duration</span>
                        <span className="tw-kv-val mono">
                          {Number.isFinite(sessionDetail.session.duration_sec) ? `${sessionDetail.session.duration_sec.toFixed(1)}s` : '—'}
                        </span>
                      </div>
                    </div>
                  </details>

                  {/* 2. Classification & Human Review (Independent) */}
                  <details className="tw-inspector-details" open>
                    <summary>
                      <span>2. Classification &amp; Review</span>
                      <ChevronDown size={13} aria-hidden="true" />
                    </summary>
                    <div className="tw-inspector-details-body">
                      <div className="tw-kv-row">
                        <span>ML Prediction</span>
                        <SeverityBadge
                          variant={mlLabelToBadge(sessionDetail.session.predicted_label)}
                          label={sessionDetail.session.predicted_label || 'UNCLASSIFIED'}
                        />
                      </div>
                      <div className="tw-kv-row">
                        <span>Model Support</span>
                        <span className="tw-kv-val mono" title="Uncalibrated Random Forest score; not a probability of attack.">
                          {sessionDetail.session.ml_score != null && Number.isFinite(sessionDetail.session.ml_score)
                            ? `${sessionDetail.session.ml_score.toFixed(4)} (uncal.)`
                            : 'N/A'}
                        </span>
                      </div>
                      <div className="tw-kv-row">
                        <span>Human Review</span>
                        <SeverityBadge
                          variant={sessionDetail.session.ml_review_required === 1 ? 'medium' : 'neutral'}
                          label={sessionDetail.session.ml_review_required === 1 ? 'Review required' : 'Not flagged'}
                        />
                      </div>
                      {sessionDetail.session.ml_review_required === 1 && (
                        <div role="status" className="tw-review-warning">
                          <div>{formatReviewReason(sessionDetail.session.ml_review_reasons)}</div>
                          {sessionDetail.session.ml_review_reasons && (
                            <details className="tw-raw-reason">
                              <summary>Technical reason</summary>
                              <pre>{sanitizeTelemetryText(sessionDetail.session.ml_review_reasons)}</pre>
                            </details>
                          )}
                        </div>
                      )}
                    </div>
                  </details>

                  {/* 3. Observed Behavior & Activity */}
                  <details className="tw-inspector-details" open>
                    <summary>
                      <span>3. Observed Behavior</span>
                      <ChevronDown size={13} aria-hidden="true" />
                    </summary>
                    <div className="tw-inspector-details-body">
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
                      <div className="tw-kv-row">
                        <span>Auth / Cmd / Files</span>
                        <span className="tw-kv-val mono">
                          {sessionDetail.session.login_attempts} auth · {sessionDetail.session.commands_count} cmd · {sessionDetail.session.downloads_count} dl
                        </span>
                      </div>
                    </div>
                  </details>

                  {/* 4. Source & SSH Client */}
                  <details className="tw-inspector-details">
                    <summary>
                      <span>4. Source &amp; SSH Client</span>
                      <ChevronDown size={13} aria-hidden="true" />
                    </summary>
                    <div className="tw-inspector-details-body">
                      <div className="tw-kv-row">
                        <span>Observed IP</span>
                        <span className="tw-kv-val mono">
                          {sanitizeTelemetryText(sessionDetail.session.source_ip)}:{sessionDetail.session.source_port}
                          <CopyButton value={sessionDetail.session.source_ip} label="source IP" />
                        </span>
                      </div>
                      {observedAddrNote && (
                        <div className="tw-kv-row">
                          <span>Address Scope</span>
                          <span className="tw-kv-val">{observedAddrNote} (not attacker identity)</span>
                        </div>
                      )}
                      <div className="tw-kv-row">
                        <span>Sensor / Proto</span>
                        <span className="tw-kv-val mono">
                          {sanitizeTelemetryText(sessionDetail.session.sensor)} / {sanitizeTelemetryText(sessionDetail.session.protocol)}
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
                    </div>
                  </details>

                  {/* 5. MITRE ATT&CK Evidence & Actions */}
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
                  {onNavigateTab && (
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <button type="button" className="viewer-button" onClick={() => onNavigateTab('threat-detection')}>
                        Open Investigations
                      </button>
                      <button type="button" className="viewer-button" onClick={() => onNavigateTab('ai-review')}>
                        AI Intelligence
                      </button>
                    </div>
                  )}
                </div>
              )}
            </aside>
          </div>
        </>
      )}
    </div>
  );
};
