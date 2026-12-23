import { AttackMappingPanel } from './AttackMappingPanel';
import React, { useState, useRef, useEffect } from 'react';
import { Terminal, X } from 'lucide-react';
import { motion, AnimatePresence, useReducedMotion } from 'motion/react';
import { CircularMlGauge } from './MotionPrimitives';
import { CyberCoreVisualizer } from './CyberCoreVisualizer';
import { motionTokens } from './motion';
import type {
  AlertRecord,
  AttackerSummary,
  LiveEvent,
  OverviewData,
  SessionRecord,
  SessionDetail,
  SystemHealthData,
} from './types';

interface BlackgridWorkspaceProps {
  syncError: boolean;
  lastSync: string;
  overview: OverviewData | null;
  events: LiveEvent[];
  sessions: SessionRecord[];
  attackers: AttackerSummary[];
  alerts: AlertRecord[];
  healthData: SystemHealthData | null;
  sessionDetail: SessionDetail | null;
  onSelectSession: (sessionId: string) => void;
  onCloseSessionDetail: () => void;
  onNavigateTab?: (tabId: string) => void;
  isLivePaused: boolean;
  onToggleLivePause: () => void;
}

function getEventColor(eventType: string): string {
  const lower = eventType.toLowerCase();
  if (lower.includes('download') || lower.includes('command.input') || lower.includes('malware')) {
    return '#FF3158';
  }
  if (lower.includes('login.failed') || lower.includes('failed')) {
    return '#FFB020';
  }
  if (lower.includes('login.success') || lower.includes('connect')) {
    return '#00FF9C';
  }
  return '#00D9FF';
}

export const BlackgridWorkspace: React.FC<BlackgridWorkspaceProps> = ({
  syncError,
  lastSync,
  overview,
  events,
  sessions,
  attackers,
  alerts,
  healthData,
  sessionDetail,
  onSelectSession,
  onCloseSessionDetail,
  onNavigateTab,
  isLivePaused,
  onToggleLivePause,
}) => {
  const [feedHeight, setFeedHeight] = useState<number>(160);
  const [feedFilterType, setFeedFilterType] = useState<string>('ALL');
  const [feedSearchIp, setFeedSearchIp] = useState<string>('');
  const [centerExpanded, setCenterExpanded] = useState<boolean>(false);
  const uniqueSensors = Array.from(
    new Set([
      ...sessions.map((s) => s.sensor).filter(Boolean),
      ...events.map((e) => e.sensor).filter(Boolean),
    ])
  );

  // Real ML classification counts
  const benignCount = sessions.filter((s) => s.predicted_label === 'BENIGN').length;
  const suspiciousCount = sessions.filter((s) => s.predicted_label === 'SUSPICIOUS').length;
  const maliciousCount = sessions.filter((s) => s.predicted_label === 'MALICIOUS').length;
  const unclassifiedCount = Math.max(0, sessions.length - benignCount - suspiciousCount - maliciousCount);

  // Real alert severity counts
  const critAlerts = alerts.filter((a) => a.severity === 'CRITICAL');
  const highAlerts = alerts.filter((a) => a.severity === 'HIGH');
  const warnAlerts = alerts.filter((a) => a.severity === 'WARNING');

  // Chronological events (filtered)
  const filteredEvents = events
    .filter((e) => feedFilterType === 'ALL' || e.event_type === feedFilterType)
    .filter((e) => !feedSearchIp || (e.source_ip ?? '').includes(feedSearchIp.trim()));


  const reduced = useReducedMotion();
  const inspector = useRef<HTMLElement>(null);
  const sessionId = sessionDetail?.session.session_id;
  useEffect(() => {
    if (sessionId && inspector.current?.offsetWidth && !inspector.current.closest('[inert]')) {
      inspector.current.focus({ preventScroll: true });
      inspector.current.scrollIntoView({ block: 'nearest' });
    }
  }, [sessionId]);

  const pending = syncError ? 'Unavailable' : 'Loading…';
  const update = isLivePaused ? 'Updates paused' : 'Polling every 8 seconds while visible';
  const metrics = overview?.metrics;
  const rows = healthData?.database.details;
  const health = healthData ? [
    ['Database', healthData.database.status],
    ['Log source', healthData.ingestion.status],
    ['Classifier', healthData.ml_model.status],
    ['HMAC key', healthData.hmac_key.status],
    ['Sensor', healthData.container.status],
    ['Last ingestion sync', healthData.ingestion.last_synced],
    ['Offset (bytes)', healthData.ingestion.watermark_offset],
    ['Event rows', rows?.raw_events_count],
    ['Session rows', rows?.sessions_count],
    ['Alert rows', rows?.alerts_count],
    ['Observed sensors', uniqueSensors.join(', ') || 'None recorded'],
  ] as const : [];

  return (
    <div className="tw-shell">
      <header className="tw-bar">
        <div>
          <h1>Technical Workspace</h1>
          <p>Review recorded activity and select a session to inspect its evidence.</p>
        </div>
        <div role="status">
          <strong>{update}</strong>
          <p>{syncError ? (overview ? 'Refresh failed · snapshot may be stale' : 'Snapshot unavailable')
            : !overview ? 'Loading snapshot…' : 'Last update ' + (lastSync || '—')}</p>
        </div>
      </header>
      <div className="tw-metrics">
        <div>Recorded events<strong>{metrics?.total_events?.toLocaleString() ?? '—'}</strong></div>
        <div>Sessions<strong>{metrics?.total_sessions?.toLocaleString() ?? '—'}</strong>{metrics && <small>{metrics.active_sessions} active</small>}</div>
        <div>Unique sources<strong>{overview?.unique_attackers?.toLocaleString() ?? '—'}</strong></div>
        <div>Alerts<strong>{metrics?.total_alerts?.toLocaleString() ?? '—'}</strong>{metrics && <small>{metrics.critical_alerts} critical</small>}</div>
      </div>

      <div className="tw-grid">
        <section className={centerExpanded ? 'tw-wide' : ''}>
          <h2>Session topology</h2>
          <p>{!overview ? pending : sessions.length ? 'Select a node or use the session list. Up to 16 sessions shown.' : 'No sessions recorded.'}</p>
          <div className="tw-map">
            <CyberCoreVisualizer
              sessions={sessions}
              events={events}
              selectedSessionId={sessionDetail?.session.session_id ?? null}
              onSelectSession={onSelectSession}
              isExpanded={centerExpanded}
              onToggleExpand={() => setCenterExpanded((prev) => !prev)}
              minHeight={340}
            />

            {/* Animated Node / Session Investigation Drawer */}
            <AnimatePresence>
              {sessionDetail && (
                <motion.aside ref={inspector} tabIndex={-1} aria-label="Session inspector"
                  initial={{ opacity: 0, x: 24 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: 24 }}
                  transition={reduced ? { duration: 0 } : motionTokens.spring.snappy}
                  className="hud-panel"
                  style={{
                    position: 'absolute',
                    top: 38,
                    right: 10,
                    bottom: 34,
                    width: 'clamp(245px, 32%, 310px)',
                    maxWidth: 'calc(100% - 20px)',
                    zIndex: 30,
                    background: 'rgba(3, 7, 11, 0.96)',
                    borderColor: '#00D9FF',
                  }}
                >
                  <span className="hud-corner-bracket hud-top-left" />
                  <span className="hud-corner-bracket hud-top-right" />
                  <span className="hud-corner-bracket hud-bottom-left" />
                  <span className="hud-corner-bracket hud-bottom-right" />

                  <div className="hud-panel-header">
                    <div className="hud-panel-title">
                      <Terminal size={12} />
                      <span>Session inspector</span>
                    </div>
                    <button
                      type="button"
                      onClick={onCloseSessionDetail}
                      className="soc-toggle-btn"
                      aria-label="Close session inspector"
                    >
                      <X size={13} />
                    </button>
                  </div>

                  <div className="hud-panel-body" style={{ fontSize: '13px' }}>
                    <div className="mono" style={{ color: '#00D9FF', fontWeight: 700, marginBottom: '6px', wordBreak: 'break-all' }}>
                      SESS // {sessionDetail.session.session_id}
                    </div>
                    <div className="hud-kv-row">
                      <span style={{ color: '#8CA6B8' }}>ORIGIN IP</span>
                      <span style={{ color: '#fff' }}>{sessionDetail.session.source_ip}:{sessionDetail.session.source_port}</span>
                    </div>
                    <div className="hud-kv-row">
                      <span style={{ color: '#8CA6B8' }}>SENSOR / PROTO</span>
                      <span style={{ color: '#00FF9C' }}>{sessionDetail.session.sensor} / {sessionDetail.session.protocol}</span>
                    </div>
                    <div className="hud-kv-row">
                      <span style={{ color: '#8CA6B8' }}>DURATION</span>
                      <span>{sessionDetail.session.duration_sec.toFixed(1)}s</span>
                    </div>
                    <div className="hud-kv-row">
                      <span style={{ color: '#8CA6B8' }}>CLASSIFICATION</span>
                      <span className="badge">
                        {sessionDetail.session.predicted_label || 'UNCLASSIFIED'}{sessionDetail.session.ml_review_required === 1 ? ' · REVIEW' : ''}
                      </span>
                    </div>
                    <div className="hud-kv-row">
                      <span style={{ color: '#8CA6B8' }}>ML SCORE (UNCAL.)</span>
                      <span style={{ color: '#00D9FF', fontWeight: 700 }}>
                        {sessionDetail.session.ml_score !== null ? sessionDetail.session.ml_score.toFixed(4) : 'N/A'}
                      </span>
                    </div>
                    <div className="hud-kv-row">
                      <span style={{ color: '#8CA6B8' }}>CMDS / LOGINS / DL</span>
                      <span>
                        {sessionDetail.session.commands_count} / {sessionDetail.session.login_attempts} / {sessionDetail.session.downloads_count}
                      </span>
                    </div>

                    <div className="hud-kv-row"><span>OBSERVED INDICATORS</span><span>{[sessionDetail.session.has_root_attempt && 'Root attempt', sessionDetail.session.has_recon_command && 'Reconnaissance', sessionDetail.session.has_suspicious_tool && 'Suspicious tool'].filter(Boolean).join(' · ') || 'None flagged'}</span></div>
                    {sessionDetail.session.ml_review_required === 1 && <div role="status" className="mono" style={{overflowWrap:'anywhere', color:'#FFB020'}}>Manual review required: {sessionDetail.session.ml_review_reasons || 'Model abstained.'}</div>}
                    <AttackMappingPanel mapping={sessionDetail.attack_mapping} />
                    <div className="mono" style={{ marginTop: '10px', marginBottom: '5px', color: '#8CA6B8', fontSize: '12px' }}>
                      LOADED SESSION EVENTS ({sessionDetail.events.length})
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '3px', maxHeight: '150px', overflowY: 'auto' }}>
                      {[...sessionDetail.events].sort((a, b) => (a.timestamp ?? '').localeCompare(b.timestamp ?? '') || a.id - b.id).map((ev) => (
                        <div
                          key={ev.id}
                          className="mono"
                          style={{
                            padding: '3px 6px',
                            background: 'rgba(0, 217, 255, 0.04)',
                            borderLeft: `2px solid ${getEventColor(ev.event_type)}`,
                            fontSize: '12px',
                          }}
                        >
                          <span style={{ color: '#adc3d3' }}>[{ev.timestamp?.substring(11, 19)}] </span>
                          <span style={{ color: getEventColor(ev.event_type) }}>{ev.event_type}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </motion.aside>
              )}
            </AnimatePresence>
          </div>

        </section>
        <section>
          <h2>Recorded sessions</h2>
          <p>{!overview ? pending : sessions.length ? `${sessions.length} loaded · ${attackers.length} source profiles` : 'No sessions recorded.'}</p>
          <div className="tw-list">
            {sessions.map(s => (
              <button key={s.session_id} className="tw-row" aria-pressed={sessionId === s.session_id}
                onClick={() => onSelectSession(s.session_id)}>
                <span className="tw-bar"><code>{s.source_ip}</code>{s.status}</span>
                <code>{s.session_id}</code>
                <span>{s.commands_count} commands · {s.login_attempts} logins</span>
                <strong>{s.predicted_label || 'Unclassified'}{s.ml_review_required === 1 && ' · Review'}</strong>
              </button>
            ))}
          </div>
        </section>
        <section className="tw-wide">
          <div className="tw-bar">
            <h2>Recorded telemetry</h2>
            <button onClick={onToggleLivePause}>{isLivePaused ? 'Resume updates' : 'Pause updates'}</button>
            {onNavigateTab && <button onClick={() => onNavigateTab('live-events')}>View events</button>}
          </div>
          <div className="tw-bar tw-controls">
            <label>Event type<select value={feedFilterType} onChange={e => setFeedFilterType(e.target.value)}>
              <option value="ALL">All types</option>
              {Array.from(new Set(events.map(e => e.event_type))).filter(t => t !== 'ALL').map(t => <option key={t}>{t}</option>)}
            </select></label>
            <label>Source IP<input type="search" value={feedSearchIp} onChange={e => setFeedSearchIp(e.target.value)} /></label>
            <label>Feed height<input type="range" min="115" max="360" value={feedHeight} onChange={e => setFeedHeight(Number(e.target.value))} /></label>
          </div>
          <div className="tw-feed" style={{ maxHeight: feedHeight }}>
            {filteredEvents.slice(0,60).map(ev => (
              <button key={ev.id} className="tw-row" onClick={() => onSelectSession(ev.session_id)}>
                <span>{ev.timestamp || '—'}</span><strong style={{color:getEventColor(ev.event_type)}}>{ev.event_type}</strong>
                <span>{ev.source_ip ?? '—'}:{ev.source_port ?? '—'}</span><span>{ev.sensor}</span><span>{ev.session_id}</span>
              </button>
            ))}
            {!filteredEvents.length && <p>{events.length ? 'No events match these filters.' : overview ? 'No events recorded.' : pending}</p>}
          </div>
        </section>
        <section>
          <div className="tw-bar"><h2>Recent alerts</h2>
            {onNavigateTab && <button onClick={() => onNavigateTab('alerts')}>View alerts</button>}
          </div>
          <p>{!overview ? pending : alerts.length ? `Loaded alerts · ${critAlerts.length} critical · ${highAlerts.length} high · ${warnAlerts.length} warning` : 'No alerts recorded.'}</p>
          {alerts.slice(0,4).map(a => <div className="tw-row" key={a.id}>
            <div className="tw-bar"><code>{a.alert_type}</code><strong>{a.severity}</strong></div>
            <code>{a.source_ip} · {a.timestamp}</code>
          </div>)}
          <h2>Loaded session classifications</h2>
          {!overview || !sessions.length ? <p>{overview ? 'No sessions to classify.' : pending}</p> : <>
              <CircularMlGauge
                benign={benignCount}
                suspicious={suspiciousCount}
                malicious={maliciousCount}
                unclassified={unclassifiedCount}
              />

            <p>Random Forest scores are uncalibrated. They do not represent attack probabilities.</p>
          </>}
        </section>
        <section>
          <h2>System health</h2>
          {!healthData && <p>{syncError ? 'Unavailable' : 'Checking…'}</p>}
          <dl>{health.map(([name,value]) => <div key={name} className="tw-bar">
            <dt>{name}</dt><dd>{String(value ?? '—')}</dd>
          </div>)}</dl>
          <p>{healthData?.container.note}</p>
        </section>
      </div>
    </div>
  );
};
