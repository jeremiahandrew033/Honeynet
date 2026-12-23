import { AttackMappingPanel } from './AttackMappingPanel';
import React, { useState, useRef, useEffect } from 'react';
import {
  Activity,
  Bell,
  Cpu,
  Database,
  Pause,
  Play,
  Radio,
  ShieldAlert,
  Terminal,
  Users,
  X,
  ChevronRight,
} from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';
import {
  AnimatedCounter,
  CircularMlGauge,
  HudPanel,
  PulsingBadge,
} from './MotionPrimitives';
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
  const [terminalHeight, setTerminalHeight] = useState<number>(160);
  const [terminalFilterType, setTerminalFilterType] = useState<string>('ALL');
  const [terminalSearchIp, setTerminalSearchIp] = useState<string>('');
  const [centerExpanded, setCenterExpanded] = useState<boolean>(false);
  const resizingRef = useRef<{ active: boolean; startY: number; startH: number }>({
    active: false,
    startY: 0,
    startH: 160,
  });

  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      if (!resizingRef.current.active) return;
      const dy = resizingRef.current.startY - e.clientY;
      const next = Math.max(115, Math.min(360, resizingRef.current.startH + dy));
      setTerminalHeight(next);
    };
    const handleMouseUp = () => {
      resizingRef.current.active = false;
    };
    window.addEventListener('mousemove', handleMouseMove);
    window.addEventListener('mouseup', handleMouseUp);
    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
    };
  }, []);

  const dbOnline = healthData?.database.status === 'Available';
  const mlAvailable = healthData?.ml_model.status === 'Available';
  const logAvailable = healthData?.ingestion.status === 'Available';
  const hmacAvailable = healthData?.hmac_key.status === 'Available';
  const systemHealthy = Boolean(dbOnline && mlAvailable && logAvailable && hmacAvailable);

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
    .filter((e) => terminalFilterType === 'ALL' || e.event_type === terminalFilterType)
    .filter((e) => !terminalSearchIp || (e.source_ip ?? '').includes(terminalSearchIp.trim()));

  return (
    <div className="blackgrid-shell">
      {/* THREE-COLUMN INTELLIGENCE WORKSPACE */}
      <div
        className="blackgrid-workspace"
        style={centerExpanded ? { gridTemplateColumns: '1fr' } : undefined}
      >
        {/* LEFT COLUMN: Sensor Info, System Diagnostics, Session Statistics */}
        {!centerExpanded && (
          <div className="blackgrid-col">
            {/* Session Statistics */}
            <HudPanel
              title="SESSION TELEMETRY"
              badge={overview ? 'SYNCED' : 'LOADING'}
              badgeTone={overview ? 'success' : 'warning'}
              icon={<Activity size={13} />}
            >
              <div className="hud-stat-grid">
                <div className="hud-stat-cell">
                  <div className="hud-stat-label">EVENTS</div>
                  <div className="hud-stat-value" style={{ color: '#00D9FF' }}>
                    <AnimatedCounter value={overview?.metrics.total_events ?? 0} />
                  </div>
                  <div className="hud-stat-sub">Recorded Cowrie events</div>
                </div>
                <div className="hud-stat-cell">
                  <div className="hud-stat-label">SESSIONS</div>
                  <div className="hud-stat-value" style={{ color: '#00FF9C' }}>
                    <AnimatedCounter value={overview?.metrics.total_sessions ?? 0} />
                  </div>
                  <div className="hud-stat-sub">
                    {overview?.metrics.active_sessions ?? 0} active
                  </div>
                </div>
                <div className="hud-stat-cell">
                  <div className="hud-stat-label">ATTACKERS</div>
                  <div className="hud-stat-value" style={{ color: '#E6F4FA' }}>
                    <AnimatedCounter value={overview?.unique_attackers ?? 0} />
                  </div>
                  <div className="hud-stat-sub">Distinct IPs</div>
                </div>
                <div className="hud-stat-cell">
                  <div className="hud-stat-label">ALERTS</div>
                  <div
                    className="hud-stat-value"
                    style={{
                      color:
                        (overview?.metrics.critical_alerts ?? 0) > 0
                          ? '#FF3158'
                          : (overview?.metrics.total_alerts ?? 0) > 0
                            ? '#FFB020'
                            : '#00FF9C',
                    }}
                  >
                    <AnimatedCounter value={overview?.metrics.total_alerts ?? 0} />
                  </div>
                  <div className="hud-stat-sub">
                    {overview?.metrics.critical_alerts ?? 0} critical
                  </div>
                </div>
              </div>
            </HudPanel>

            {/* Sensor Information */}
            <HudPanel
              title="SENSOR NODES"
              badge={logAvailable ? 'LOG READY' : 'OFFLINE'}
              badgeTone={logAvailable ? 'success' : 'warning'}
              icon={<Radio size={13} />}
            >
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>LOG STREAM</span>
                <span style={{ color: logAvailable ? '#00FF9C' : '#FFB020', fontWeight: 700 }}>
                  {healthData?.ingestion.status?.toUpperCase() || 'CHECKING'}
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>OBSERVED SENSORS</span>
                <span style={{ color: '#00D9FF' }}>
                  {uniqueSensors.length > 0 ? uniqueSensors.join(', ') : 'NONE'}
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>WATERMARK</span>
                <span style={{ color: '#E6F4FA' }}>
                  {healthData?.ingestion.watermark_offset ?? '0'} bytes
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>LAST SYNC</span>
                <span style={{ color: '#8CA6B8', fontSize: '9.5px' }}>
                  {healthData?.ingestion.last_synced || 'N/A'}
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>CONTAINER</span>
                <span style={{ color: '#FFB020', fontSize: '9.5px' }}>
                  {healthData?.container.status?.toUpperCase() || 'RESTRICTED'}
                </span>
              </div>
            </HudPanel>

            {/* System Diagnostics */}
            <HudPanel
              title="SYSTEM DIAGNOSTICS"
              badge={systemHealthy ? 'NOMINAL' : 'CHECK'}
              badgeTone={systemHealthy ? 'success' : 'critical'}
              icon={<Database size={13} />}
              style={{ flex: 1 }}
            >
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>SQLITE STORE</span>
                <span style={{ color: dbOnline ? '#00FF9C' : '#FF3158', fontWeight: 700 }}>
                  {dbOnline ? 'AVAILABLE' : 'OFFLINE'}
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>HMAC KEY VAULT</span>
                <span style={{ color: hmacAvailable ? '#00FF9C' : '#FF3158', fontWeight: 700 }}>
                  {hmacAvailable ? 'AVAILABLE' : 'MISSING'}
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>RF CLASSIFIER</span>
                <span style={{ color: mlAvailable ? '#00FF9C' : '#FFB020', fontWeight: 700 }}>
                  {mlAvailable ? 'AVAILABLE' : 'UNLOADED'}
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>DB RAW_EVENTS</span>
                <span style={{ color: '#00D9FF' }}>
                  {String(healthData?.database.details?.raw_events_count ?? overview?.metrics.total_events ?? 0)}
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>DB SESSIONS</span>
                <span style={{ color: '#00D9FF' }}>
                  {String(healthData?.database.details?.sessions_count ?? overview?.metrics.total_sessions ?? 0)}
                </span>
              </div>
              <div className="hud-kv-row">
                <span style={{ color: '#8CA6B8' }}>DB ALERTS</span>
                <span style={{ color: '#00D9FF' }}>
                  {String(healthData?.database.details?.alerts_count ?? overview?.metrics.total_alerts ?? 0)}
                </span>
              </div>
            </HudPanel>
          </div>
        )}

        {/* CENTER COLUMN: Dominant Hexagonal Core, Rings, Radar, Zoom/Pan, Node Inspector */}
        <div className="blackgrid-center-col">
          <CyberCoreVisualizer
            sessions={sessions}
            events={events}
            selectedSessionId={sessionDetail?.session.session_id ?? null}
            onSelectSession={onSelectSession}
            systemOnline={systemHealthy}
            isExpanded={centerExpanded}
            onToggleExpand={() => setCenterExpanded((prev) => !prev)}
            minHeight={340}
          />

          {/* Animated Node / Session Investigation Drawer */}
          <AnimatePresence>
            {sessionDetail && (
              <motion.aside
                initial={{ opacity: 0, x: 24 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: 24 }}
                transition={motionTokens.spring.snappy}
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
                    <span>NODE INSPECTOR</span>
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

                <div className="hud-panel-body" style={{ fontSize: '10.5px' }}>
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
                    <span className={`badge badge-${(sessionDetail.session.predicted_label || 'unclassified').toLowerCase()}`}>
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
                  <div className="mono" style={{ marginTop: '10px', marginBottom: '5px', color: '#8CA6B8', fontSize: '9.5px' }}>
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
                          fontSize: '9.5px',
                        }}
                      >
                        <span style={{ color: '#526B7D' }}>[{ev.timestamp?.substring(11, 19)}] </span>
                        <span style={{ color: getEventColor(ev.event_type) }}>{ev.event_type}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </motion.aside>
            )}
          </AnimatePresence>
        </div>

        {/* RIGHT COLUMN: Alerts, Circular ML Gauge, Attacker Intel, Severity & Active Sessions */}
        {!centerExpanded && (
          <div className="blackgrid-col">
            {/* Circular ML Classification Visualization */}
            <HudPanel
              title="ML CLASSIFICATION ENGINE"
              badge="SUPERVISED RF"
              badgeTone={mlAvailable ? 'primary' : 'warning'}
              icon={<Cpu size={13} />}
            >
              <CircularMlGauge
                benign={benignCount}
                suspicious={suspiciousCount}
                malicious={maliciousCount}
                unclassified={unclassifiedCount}
              />
              <div className="mono" style={{ fontSize: '9px', color: '#526B7D', marginTop: '8px', borderTop: '1px solid rgba(0, 217, 255, 0.1)', paddingTop: '5px' }}>
                NOTE: Random Forest decision scores are uncalibrated, not attack probabilities.
              </div>
            </HudPanel>

            {/* Threat Severity Distribution & Security Alerts */}
            <HudPanel
              title="SECURITY ALERTS QUEUE"
              badge={`${alerts.length} TOTAL`}
              badgeTone={critAlerts.length > 0 ? 'critical' : alerts.length > 0 ? 'warning' : 'success'}
              icon={<Bell size={13} />}
              rightSlot={
                onNavigateTab ? (
                  <button
                    type="button"
                    onClick={() => onNavigateTab('alerts')}
                    className="soc-toggle-btn"
                    title="Open Alerts View"
                  >
                    <ChevronRight size={12} />
                  </button>
                ) : null
              }
            >
              {/* Severity Distribution Strip */}
              <div className="mono" style={{ display: 'flex', gap: '6px', marginBottom: '8px', fontSize: '9.5px' }}>
                <span className="severity-pill critical">CRIT: {critAlerts.length}</span>
                <span className="severity-pill high">HIGH: {highAlerts.length}</span>
                <span className="severity-pill warning">WARN: {warnAlerts.length}</span>
              </div>

              {alerts.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', maxHeight: '110px', overflowY: 'auto' }}>
                  {alerts.slice(0, 4).map((alt) => (
                    <div
                      key={alt.id}
                      style={{
                        padding: '6px 8px',
                        background: 'rgba(255, 49, 88, 0.05)',
                        borderLeft: `2px solid ${alt.severity === 'CRITICAL' ? '#FF3158' : '#FFB020'}`,
                        fontSize: '10px',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span className="mono" style={{ fontWeight: 700, color: '#fff' }}>{alt.alert_type}</span>
                        <span className={`severity-pill ${alt.severity.toLowerCase()}`}>{alt.severity}</span>
                      </div>
                      <div className="mono" style={{ color: '#8CA6B8', fontSize: '9.5px', marginTop: '2px' }}>
                        {alt.source_ip} • {alt.timestamp?.substring(11, 19)}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="mono" style={{ padding: '10px 8px', border: '1px dashed rgba(0, 255, 156, 0.25)', color: '#00FF9C', fontSize: '10px', textAlign: 'center' }}>
                  0 ACTIVE ALERTS // ALL RULE THRESHOLDS NOMINAL
                </div>
              )}
            </HudPanel>

            {/* Attacker Intelligence & Active Sessions */}
            <HudPanel
              title="ATTACKER INTEL & SESSIONS"
              badge={`${attackers.length} IPS`}
              badgeTone="primary"
              icon={<Users size={13} />}
              style={{ flex: 1 }}
            >
              <div className="mono" style={{ fontSize: '9px', color: '#526B7D', marginBottom: '5px' }}>
                TOP OBSERVED ORIGINS (CLICK SESSION TO INSPECT)
              </div>
              {sessions.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                  {sessions.slice(0, 5).map((s) => {
                    const isActive = s.status === 'active';
                    return (
                      <div
                        key={s.session_id}
                        onClick={() => onSelectSession(s.session_id)}
                        style={{
                          padding: '6px 8px',
                          background:
                            sessionDetail?.session.session_id === s.session_id
                              ? 'rgba(0, 217, 255, 0.14)'
                              : 'rgba(3, 7, 11, 0.75)',
                          border:
                            sessionDetail?.session.session_id === s.session_id
                              ? '1px solid #00D9FF'
                              : '1px solid rgba(0, 217, 255, 0.14)',
                          cursor: 'pointer',
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                        }}
                      >
                        <div>
                          <div className="mono" style={{ fontSize: '10.5px', color: '#E6F4FA', fontWeight: 700 }}>
                            {s.source_ip}
                          </div>
                          <div className="mono" style={{ fontSize: '9px', color: '#8CA6B8' }}>
                            {s.session_id.substring(0, 8)} • {s.commands_count} cmds • {s.login_attempts} logins
                          </div>
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '2px' }}>
                          <span className={`badge ${isActive ? 'badge-info' : ''}`}>{s.status}</span>
                          <span className={`badge badge-${(s.predicted_label || 'benign').toLowerCase()}`}>
                            {s.predicted_label || 'UNCLASS'}{s.ml_review_required === 1 ? ' · REVIEW' : ''}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="soc-empty">
                  <div className="soc-empty-title">NO SESSIONS OBSERVED</div>
                </div>
              )}
            </HudPanel>
          </div>
        )}
      </div>

      {/* BOTTOM: RESIZABLE LIVE TELEMETRY TERMINAL */}
      <div className="blackgrid-terminal-dock" style={{ height: `${terminalHeight}px` }}>
        <div
          className="terminal-resize-handle"
          onMouseDown={(e) => {
            resizingRef.current = { active: true, startY: e.clientY, startH: terminalHeight };
          }}
          title="Drag to resize telemetry terminal"
        />

        <div className="terminal-toolbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', color: '#00FF9C', fontWeight: 700 }}>
              <Terminal size={12} />
              <span>root@honeynet:~# tail -f cowrie.telemetry</span>
            </span>
            <PulsingBadge
              color={isLivePaused ? '#FFB020' : '#00FF9C'}
              label={isLivePaused ? 'PAUSED' : 'STREAMING'}
              size={6}
            />
            <span style={{ color: '#526B7D' }}>({filteredEvents.length}/{events.length} events)</span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <select
              className="soc-select"
              style={{ padding: '2px 6px', fontSize: '10px' }}
              value={terminalFilterType}
              onChange={(e) => setTerminalFilterType(e.target.value)}
              aria-label="Filter terminal event type"
            >
              <option value="ALL">ALL EVENTS</option>
              {Array.from(new Set(events.map((e) => e.event_type))).map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>

            <input
              type="text"
              className="soc-input"
              style={{ padding: '2px 7px', fontSize: '10px', width: '130px' }}
              placeholder="Filter IP..."
              value={terminalSearchIp}
              onChange={(e) => setTerminalSearchIp(e.target.value)}
              aria-label="Filter terminal by source IP"
            />

            <button
              type="button"
              onClick={onToggleLivePause}
              className="soc-btn-refresh"
              style={{
                padding: '3px 8px',
                fontSize: '10px',
                borderColor: isLivePaused ? '#FFB020' : 'rgba(0, 255, 156, 0.35)',
                color: isLivePaused ? '#FFB020' : '#00FF9C',
              }}
            >
              {isLivePaused ? <Play size={11} /> : <Pause size={11} />}
              <span>{isLivePaused ? 'RESUME' : 'PAUSE'}</span>
            </button>

            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('live-events')}
                className="soc-btn-refresh"
                style={{ padding: '3px 8px', fontSize: '10px' }}
              >
                <ShieldAlert size={11} />
                <span>FULL LOG</span>
              </button>
            )}
          </div>
        </div>

        <div className="hud-terminal-feed">
          {filteredEvents.length > 0 ? (
            filteredEvents.slice(0, 60).map((ev) => {
              const color = getEventColor(ev.event_type);
              return (
                <motion.div
                  key={ev.id}
                  initial={{ opacity: 0, x: -6 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.14 }}
                  className="hud-terminal-line"
                  onClick={() => onSelectSession(ev.session_id)}
                  style={{ cursor: 'pointer' }}
                >
                  <span style={{ color: '#526B7D' }}>[{ev.timestamp}]</span>
                  <span style={{ color, fontWeight: 700, minWidth: '170px' }}>{ev.event_type}</span>
                  <span style={{ color: '#8CA6B8' }}>SRC=</span>
                  <span style={{ color: '#00FF9C' }}>
                    {ev.source_ip}:{ev.source_port}
                  </span>
                  <span style={{ color: '#8CA6B8' }}>SENSOR=</span>
                  <span style={{ color: '#E6F4FA' }}>{ev.sensor}</span>
                  <span style={{ color: '#526B7D' }}>SESS={ev.session_id.substring(0, 12)}</span>
                </motion.div>
              );
            })
          ) : (
            <div style={{ padding: '16px', textAlign: 'center', color: '#526B7D' }}>
              [NO MATCHING TELEMETRY EVENTS IN STREAM]
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
