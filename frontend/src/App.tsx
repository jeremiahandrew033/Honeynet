import { useEffect, useState } from 'react';
import {
  ShieldAlert,
  Activity,
  Radar,
  Users,
  BarChart3,
  Bell,
  Cpu,
  HeartPulse,
  RefreshCw,
  LogOut,
  ShieldCheck,
  Download,
} from 'lucide-react';
import {
  fetchOverview,
  fetchTimeline,
  fetchEvents,
  fetchSessions,
  fetchSessionDetail,
  fetchAttackers,
  fetchEventDistribution,
  fetchAlerts,
  fetchMLPerformance,
  fetchSystemHealth,
  fetchCurrentUser,
  logout,
  getExportUrl,
} from './api';
import { LoginView } from './LoginView';
import { AnimatedCounter, MotionCard, PulsingBadge } from './MotionPrimitives';
import { motion, AnimatePresence } from 'motion/react';
import { motionTokens, pageVariants } from './motion';
import type {
  OverviewData,
  TimelineBucket,
  LiveEvent,
  SessionRecord,
  AttackerSummary,
  EventTypeDistribution,
  AlertRecord,
  MLPerformanceData,
  SystemHealthData,
} from './types';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ScatterChart,
  Scatter,
  ZAxis,
} from 'recharts';

export function App() {
  const [operator, setOperator] = useState<{ username: string; role: string } | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [activeTab, setActiveTab] = useState<string>('overview');
  const [lastSync, setLastSync] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);

  // Data states
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [timeline, setTimeline] = useState<TimelineBucket[]>([]);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [sessionDetail, setSessionDetail] = useState<{ session: SessionRecord; events: LiveEvent[] } | null>(null);
  const [attackers, setAttackers] = useState<AttackerSummary[]>([]);
  const [distribution, setDistribution] = useState<EventTypeDistribution[]>([]);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [mlData, setMlData] = useState<MLPerformanceData | null>(null);
  const [healthData, setHealthData] = useState<SystemHealthData | null>(null);

  // Filters
  const [eventFilterType, setEventFilterType] = useState<string>('ALL');
  const [eventSearchIp, setEventSearchIp] = useState<string>('');
  const [sessionLabelFilter, setSessionLabelFilter] = useState<string>('ALL');
  const [alertSeverityFilter, setAlertSeverityFilter] = useState<string>('ALL');


  const loadAllData = async () => {
    setLoading(true);
    try {
      const [ov, tl, ev, sess, att, dist, alt, ml, hl] = await Promise.all([
        fetchOverview(),
        fetchTimeline(30),
        fetchEvents({ limit: 100 }),
        fetchSessions({ limit: 100 }),
        fetchAttackers(),
        fetchEventDistribution(),
        fetchAlerts({ limit: 100 }),
        fetchMLPerformance(),
        fetchSystemHealth(),
      ]);

      setOverview(ov);
      setTimeline(tl);
      setEvents(ev.events || []);
      setSessions(sess);
      setAttackers(att);
      setDistribution(dist);
      setAlerts(alt);
      setMlData(ml);
      setHealthData(hl);
      setLastSync(new Date().toISOString().substring(11, 19) + ' UTC');
    } catch (err) {
      console.error('Failed to load SOC telemetry:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    // Check initial authentication state
    fetchCurrentUser()
      .then((res) => {
        setOperator(res.operator);
        loadAllData();
      })
      .catch(() => {
        setOperator(null);
      })
      .finally(() => {
        setCheckingAuth(false);
      });
  }, []);


  const handleLogout = async () => {
    await logout();
    setOperator(null);
  };

  const handleSelectSession = async (sessId: string) => {
    try {
      const detail = await fetchSessionDetail(sessId);
      setSessionDetail(detail);
    } catch (err) {
      console.error('Failed to load session detail', err);
    }
  };

  if (checkingAuth) {
    return (
      <div style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        height: '100vh',
        backgroundColor: '#06090e',
        color: '#94a3b8',
        fontSize: '13px',
        gap: '12px'
      }}>
        <div style={{
          width: '36px',
          height: '36px',
          borderRadius: '8px',
          background: 'linear-gradient(135deg, #0ea5e9 0%, #06b6d4 100%)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: '#fff',
          boxShadow: '0 0 16px rgba(14, 165, 233, 0.4)'
        }}>
          <ShieldAlert size={20} />
        </div>
        <div style={{ fontFamily: 'monospace', letterSpacing: '0.08em', color: '#06b6d4', fontSize: '11px', textTransform: 'uppercase' }}>
          HONEYNET // Verifying Operator Credentials...
        </div>
      </div>
    );
  }

  if (!operator) {
    return (
      <LoginView
        onSuccess={(user) => {
          setOperator(user);
          loadAllData();
        }}
      />
    );
  }

  const navItems = [
    { id: 'overview', label: 'Overview', icon: BarChart3 },
    { id: 'live-events', label: 'Live Monitoring', icon: Activity },
    { id: 'threat-detection', label: 'Threat Detection', icon: Radar },
    { id: 'attackers', label: 'Attacker Analysis', icon: Users },
    { id: 'analytics', label: 'Attack Analytics', icon: ShieldAlert },
    { id: 'alerts', label: 'Security Alerts', icon: Bell },
    { id: 'ml-perf', label: 'ML Performance', icon: Cpu },
    { id: 'system-health', label: 'System Health', icon: HeartPulse },
  ];

  return (
    <div className="app-container">
      {/* Sidebar Navigation */}
      <aside className="soc-sidebar">
        <div className="soc-brand">
          <div className="soc-brand-icon">
            <ShieldAlert size={16} />
          </div>
          <div className="soc-brand-text">
            <span className="soc-brand-title">HONEYNET</span>
            <span className="soc-brand-sub">Intelligent Security Operations Center</span>
          </div>
        </div>

        <nav className="soc-nav">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <motion.div
                key={item.id}
                className={`soc-nav-item ${isActive ? 'active' : ''}`}
                onClick={() => setActiveTab(item.id)}
                whileHover={{ x: 3 }}
                whileTap={{ scale: 0.98 }}
                transition={{ duration: motionTokens.duration.micro }}
                style={{ position: 'relative' }}
              >
                {isActive && (
                  <motion.div
                    layoutId="activeNavIndicator"
                    style={{
                      position: 'absolute',
                      left: 0,
                      top: '20%',
                      bottom: '20%',
                      width: '3px',
                      backgroundColor: '#0ea5e9',
                      borderRadius: '0 2px 2px 0',
                      boxShadow: '0 0 8px #0ea5e9',
                    }}
                    transition={{ type: 'spring', stiffness: 350, damping: 30 }}
                  />
                )}
                <Icon className="soc-nav-icon" />
                <span>{item.label}</span>
              </motion.div>
            );
          })}
        </nav>

        <div className="soc-sidebar-footer">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingBottom: '8px', marginBottom: '8px', borderBottom: '1px solid rgba(255,255,255,0.08)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <ShieldCheck size={14} style={{ color: operator.role === 'admin' ? '#ef4444' : '#0ea5e9' }} />
              <div style={{ fontSize: '11px', fontWeight: 600, color: '#f1f5f9' }}>{operator.username}</div>
            </div>
            <span style={{ fontSize: '9.5px', textTransform: 'uppercase', padding: '1px 5px', borderRadius: '3px', background: 'rgba(14, 165, 233, 0.15)', color: '#38bdf8', fontFamily: 'monospace' }}>
              {operator.role}
            </span>
          </div>

          <div className="soc-telemetry-item">
            <span>Database:</span>
            <span className="soc-telemetry-val" style={{ color: '#10b981' }}>ONLINE</span>
          </div>
          <div className="soc-telemetry-item">
            <span>Interface:</span>
            <span className="soc-telemetry-val">Read-Only</span>
          </div>

          <button
            onClick={handleLogout}
            style={{
              marginTop: '10px',
              width: '100%',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '6px',
              padding: '5px',
              backgroundColor: 'rgba(239, 68, 68, 0.1)',
              border: '1px solid rgba(239, 68, 68, 0.25)',
              borderRadius: '4px',
              color: '#f87171',
              fontSize: '11px',
              cursor: 'pointer',
            }}
          >
            <LogOut size={12} />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="soc-main">
        {/* Top Header */}
        <header className="soc-header">
          <div className="soc-header-left">
            <span className="soc-tag soc-tag-primary">HONEYNET CORE</span>
            <span className="soc-tag soc-tag-success" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
              <PulsingBadge color="#10b981" size={6} />
              <span>SENSOR ONLINE</span>
            </span>
            <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
              Intelligent Security Operations Center Telemetry
            </span>
          </div>

          <div className="soc-header-right">
            <span>SYNC: {lastSync}</span>
            <button className="soc-btn-refresh" onClick={loadAllData} disabled={loading}>
              <RefreshCw size={12} className={loading ? 'spin' : ''} />
              <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
            </button>
          </div>
        </header>

        {/* Viewport Router */}
        <div className="soc-content">
          <AnimatePresence mode="wait">
            <motion.div
              key={activeTab}
              variants={pageVariants}
              initial="initial"
              animate="animate"
              exit="exit"
              style={{ width: '100%' }}
            >
              {/* TAB 1: OVERVIEW */}
              {activeTab === 'overview' && (
            <div>
              <div className="soc-page-header">
                <h1 className="soc-title">Operational Overview</h1>
                <p className="soc-subtitle">Real-time threat intelligence and sensor telemetry aggregated from the active database</p>
              </div>

              {/* 5 KPI Cards */}
              <div className="soc-kpi-grid">
                <MotionCard className="soc-kpi-card">
                  <div className="soc-kpi-bar" style={{ background: '#06b6d4' }}></div>
                  <div className="soc-kpi-label">Ingested Events</div>
                  <div className="soc-kpi-val">
                    <AnimatedCounter value={overview?.metrics.total_events ?? 0} />
                  </div>
                  <div className="soc-kpi-sub">Verified Cowrie events</div>
                </MotionCard>

                <MotionCard className="soc-kpi-card">
                  <div className="soc-kpi-bar" style={{ background: '#0ea5e9' }}></div>
                  <div className="soc-kpi-label">Total Sessions</div>
                  <div className="soc-kpi-val">
                    <AnimatedCounter value={overview?.metrics.total_sessions ?? 0} />
                  </div>
                  <div className="soc-kpi-sub">
                    <span style={{ color: '#38bdf8' }}>{overview?.metrics.active_sessions ?? 0} active</span> •{' '}
                    {(overview?.metrics.total_sessions ?? 0) - (overview?.metrics.active_sessions ?? 0)} closed
                  </div>
                </MotionCard>

                <MotionCard className="soc-kpi-card">
                  <div className="soc-kpi-bar" style={{ background: (overview?.metrics.critical_alerts ?? 0) > 0 ? '#ef4444' : '#f59e0b' }}></div>
                  <div className="soc-kpi-label">Security Alerts</div>
                  <div className="soc-kpi-val">
                    <AnimatedCounter value={overview?.metrics.total_alerts ?? 0} />
                  </div>
                  <div className="soc-kpi-sub">
                    <span style={{ color: '#f87171' }}>{overview?.metrics.critical_alerts ?? 0} critical</span> generated
                  </div>
                </MotionCard>

                <MotionCard className="soc-kpi-card">
                  <div className="soc-kpi-bar" style={{ background: (overview?.metrics.malicious_sessions ?? 0) > 0 ? '#ef4444' : '#10b981' }}></div>
                  <div className="soc-kpi-label">Flagged Threats</div>
                  <div className="soc-kpi-val">
                    <AnimatedCounter value={overview?.metrics.malicious_sessions ?? 0} />
                  </div>
                  <div className="soc-kpi-sub">
                    <span style={{ color: '#fbbf24' }}>{overview?.metrics.suspicious_sessions ?? 0} suspicious</span> sessions
                  </div>
                </MotionCard>

                <MotionCard className="soc-kpi-card">
                  <div className="soc-kpi-bar" style={{ background: '#06b6d4' }}></div>
                  <div className="soc-kpi-label">Threat Origins</div>
                  <div className="soc-kpi-val">
                    <AnimatedCounter value={overview?.unique_attackers ?? 0} />
                  </div>
                  <div className="soc-kpi-sub">Distinct attacking IPs</div>
                </MotionCard>
              </div>

              {/* Main Visuals Grid: Timeline & Threat Posture */}
              <div className="soc-grid-2">
                <div className="soc-panel">
                  <div className="soc-panel-header">
                    <span className="soc-panel-title">Session Activity Over Time</span>
                    <span className="soc-panel-meta">UTC HOURLY BUCKETS</span>
                  </div>
                  {timeline.length > 0 ? (
                    <div style={{ width: '100%', height: 210 }}>
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={timeline} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                          <XAxis dataKey="time_bucket" stroke="#64748b" fontSize={10} tickLine={false} />
                          <YAxis stroke="#64748b" fontSize={10} tickLine={false} allowDecimals={false} />
                          <Tooltip
                            contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 4, fontSize: 11 }}
                            itemStyle={{ color: '#f8fafc' }}
                          />
                          <Bar dataKey="session_count" fill="#0ea5e9" radius={[2, 2, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  ) : (
                    <div className="soc-empty">
                      <div className="soc-empty-title">No Timeline Records</div>
                      <div className="soc-empty-sub">Timestamped records will populate as sessions are reconstructed.</div>
                    </div>
                  )}
                </div>

                <div className="soc-panel">
                  <div className="soc-panel-header">
                    <span className="soc-panel-title">Threat Posture Distribution</span>
                    <span className="soc-panel-meta">ML CLASSIFICATION</span>
                  </div>
                  {sessions.length > 0 ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginTop: 10 }}>
                      {(() => {
                        const benign = sessions.filter((s) => s.predicted_label === 'BENIGN').length;
                        const susp = sessions.filter((s) => s.predicted_label === 'SUSPICIOUS').length;
                        const mal = sessions.filter((s) => s.predicted_label === 'MALICIOUS').length;
                        const total = Math.max(sessions.length, 1);
                        return (
                          <>
                            <div>
                              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                                <span style={{ color: '#10b981', fontWeight: 600 }}>BENIGN</span>
                                <span className="mono">{benign} ({(benign / total * 100).toFixed(1)}%)</span>
                              </div>
                              <div style={{ height: 6, background: '#1e293b', borderRadius: 3, overflow: 'hidden' }}>
                                <div style={{ height: '100%', width: `${Math.max(benign / total * 100, 2)}%`, background: '#10b981' }}></div>
                              </div>
                            </div>

                            <div>
                              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                                <span style={{ color: '#f59e0b', fontWeight: 600 }}>SUSPICIOUS</span>
                                <span className="mono">{susp} ({(susp / total * 100).toFixed(1)}%)</span>
                              </div>
                              <div style={{ height: 6, background: '#1e293b', borderRadius: 3, overflow: 'hidden' }}>
                                <div style={{ height: '100%', width: `${Math.max(susp / total * 100, susp > 0 ? 2 : 0)}%`, background: '#f59e0b' }}></div>
                              </div>
                            </div>

                            <div>
                              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                                <span style={{ color: '#ef4444', fontWeight: 600 }}>MALICIOUS</span>
                                <span className="mono">{mal} ({(mal / total * 100).toFixed(1)}%)</span>
                              </div>
                              <div style={{ height: 6, background: '#1e293b', borderRadius: 3, overflow: 'hidden' }}>
                                <div style={{ height: '100%', width: `${Math.max(mal / total * 100, mal > 0 ? 2 : 0)}%`, background: '#ef4444' }}></div>
                              </div>
                            </div>

                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: 8, borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 8 }}>
                              Total classified: <strong>{sessions.length}</strong> • Decision scores represent uncalibrated Random Forest tree vote ratios.
                            </div>
                          </>
                        );
                      })()}
                    </div>
                  ) : (
                    <div className="soc-empty">
                      <div className="soc-empty-title">No Classification Data</div>
                      <div className="soc-empty-sub">Sessions will appear here once classified by the pipeline.</div>
                    </div>
                  )}
                </div>
              </div>

              {/* Bottom Feeds: Recent Sessions & Alerts */}
              <div className="soc-grid-equal">
                <div className="soc-panel">
                  <div className="soc-panel-header">
                    <span className="soc-panel-title">Recent Reconstructed Sessions</span>
                    <span className="soc-panel-meta">TOP 5 ENTRIES</span>
                  </div>
                  {sessions.length > 0 ? (
                    <div className="soc-table-wrapper">
                      <table className="soc-table">
                        <thead>
                          <tr>
                            <th>Session</th>
                            <th>IP</th>
                            <th>Status</th>
                            <th>Cmds</th>
                            <th>Label</th>
                          </tr>
                        </thead>
                        <tbody>
                          {sessions.slice(0, 5).map((s) => (
                            <tr key={s.session_id}>
                              <td className="mono" style={{ color: '#38bdf8' }}>{s.session_id.substring(0, 10)}...</td>
                              <td className="mono">{s.source_ip}</td>
                              <td>
                                <span className="badge" style={{ color: s.status === 'active' ? '#38bdf8' : '#94a3b8' }}>
                                  {s.status}
                                </span>
                              </td>
                              <td className="mono">{s.commands_count}</td>
                              <td>
                                <span className={`badge badge-${(s.predicted_label || 'benign').toLowerCase()}`}>
                                  {s.predicted_label || 'UNCLASSIFIED'}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="soc-empty">
                      <div className="soc-empty-title">Zero Sessions Recorded</div>
                    </div>
                  )}
                </div>

                <div className="soc-panel">
                  <div className="soc-panel-header">
                    <span className="soc-panel-title">Critical & High Priority Alerts</span>
                    <span className="soc-panel-meta">ACTIVE QUEUE</span>
                  </div>
                  {alerts.length > 0 ? (
                    <div className="soc-table-wrapper">
                      <table className="soc-table">
                        <thead>
                          <tr>
                            <th>Severity</th>
                            <th>Rule Type</th>
                            <th>Session</th>
                            <th>Origin IP</th>
                          </tr>
                        </thead>
                        <tbody>
                          {alerts.slice(0, 5).map((a) => (
                            <tr key={a.id}>
                              <td>
                                <span className={`badge badge-${a.severity.toLowerCase()}`}>{a.severity}</span>
                              </td>
                              <td>{a.alert_type}</td>
                              <td className="mono">{a.session_id.substring(0, 10)}...</td>
                              <td className="mono">{a.source_ip}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="soc-empty">
                      <div className="soc-empty-title">Zero Security Alerts</div>
                      <div className="soc-empty-sub">No critical or high severity alerts currently recorded.</div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: LIVE MONITORING */}
          {activeTab === 'live-events' && (
            <div>
              <div className="soc-page-header">
                <h1 className="soc-title">Live Sensor Monitoring</h1>
                <p className="soc-subtitle">Safe Cowrie event stream • Raw payloads and credential fields strictly excluded</p>
              </div>

              {/* Filter controls */}
              <div className="soc-filter-bar">
                <select
                  className="soc-select"
                  value={eventFilterType}
                  onChange={(e) => setEventFilterType(e.target.value)}
                >
                  <option value="ALL">All Event Types</option>
                  {Array.from(new Set(events.map((e) => e.event_type))).map((t) => (
                    <option key={t} value={t}>{t}</option>
                  ))}
                </select>

                <input
                  type="text"
                  className="soc-input"
                  placeholder="Filter by Source IP..."
                  value={eventSearchIp}
                  onChange={(e) => setEventSearchIp(e.target.value)}
                />
              </div>

              <div className="soc-panel">
                <div className="soc-panel-header">
                  <span className="soc-panel-title">Event Log</span>
                  <span className="soc-panel-meta">FETCHED RECORDS ({events.length})</span>
                </div>
                <div className="soc-table-wrapper">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Timestamp</th>
                        <th>Event Type</th>
                        <th>Source IP</th>
                        <th>Port</th>
                        <th>Session</th>
                        <th>Sensor</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events
                        .filter((e) => eventFilterType === 'ALL' || e.event_type === eventFilterType)
                        .filter((e) => !eventSearchIp || e.source_ip.includes(eventSearchIp))
                        .map((ev) => (
                          <tr key={ev.id}>
                            <td className="mono">{ev.id}</td>
                            <td className="mono" style={{ color: '#94a3b8' }}>{ev.timestamp}</td>
                            <td>
                              <span className="badge" style={{ background: 'rgba(14, 165, 233, 0.1)', color: '#38bdf8' }}>
                                {ev.event_type}
                              </span>
                            </td>
                            <td className="mono">{ev.source_ip}</td>
                            <td className="mono">{ev.source_port}</td>
                            <td className="mono" style={{ color: '#38bdf8' }}>{ev.session_id.substring(0, 12)}...</td>
                            <td className="mono">{ev.sensor}</td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: THREAT DETECTION */}
          {activeTab === 'threat-detection' && (
            <div>
              <div className="soc-page-header">
                <h1 className="soc-title">Threat Detection & Session Drill-Down</h1>
                <p className="soc-subtitle">Reconstructed sessions, 8-feature ML feature vector, and decision score threshold inspection</p>
              </div>

              <div className="soc-banner">
                <div>
                  <div className="soc-banner-title">Model Decision Notice</div>
                  <div className="soc-banner-desc">
                    Machine learning scores represent Random Forest tree vote ratios (uncalibrated decision scores),
                    NOT calibrated real-world probabilities. Alert thresholds: Suspicious &ge; 0.40, Malicious &ge; 0.75.
                    Rule severity labels (CRITICAL / HIGH / WARNING) operate independently from ML class labels.
                  </div>
                </div>
              </div>

              {/* Filter controls */}
              <div className="soc-filter-bar">
                <select
                  className="soc-select"
                  value={sessionLabelFilter}
                  onChange={(e) => setSessionLabelFilter(e.target.value)}
                >
                  <option value="ALL">All Predicted Labels</option>
                  <option value="BENIGN">BENIGN</option>
                  <option value="SUSPICIOUS">SUSPICIOUS</option>
                  <option value="MALICIOUS">MALICIOUS</option>
                </select>
              </div>

              <div className="soc-panel">
                <div className="soc-panel-header">
                  <span className="soc-panel-title">Session Records (Click to Inspect)</span>
                  <span className="soc-panel-meta">8 BEHAVIORAL FEATURES</span>
                </div>
                <div className="soc-table-wrapper">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Session ID</th>
                        <th>Source IP</th>
                        <th>Status</th>
                        <th>Duration</th>
                        <th>Logins</th>
                        <th>Cmds</th>
                        <th>Downloads</th>
                        <th>Root Attempt</th>
                        <th>Predicted Label</th>
                        <th>Uncalibrated Score</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sessions
                        .filter((s) => sessionLabelFilter === 'ALL' || s.predicted_label === sessionLabelFilter)
                        .map((s) => (
                          <tr
                            key={s.session_id}
                            style={{ cursor: 'pointer' }}
                            onClick={() => handleSelectSession(s.session_id)}
                          >
                            <td className="mono" style={{ color: '#38bdf8' }}>{s.session_id}</td>
                            <td className="mono">{s.source_ip}</td>
                            <td><span className="badge">{s.status}</span></td>
                            <td className="mono">{s.duration_sec.toFixed(1)}s</td>
                            <td className="mono">{s.login_attempts}</td>
                            <td className="mono">{s.commands_count}</td>
                            <td className="mono">{s.downloads_count}</td>
                            <td>{s.has_root_attempt ? 'TRUE' : 'FALSE'}</td>
                            <td>
                              <span className={`badge badge-${(s.predicted_label || 'benign').toLowerCase()}`}>
                                {s.predicted_label || 'UNCLASSIFIED'}
                              </span>
                            </td>
                            <td className="mono" style={{ fontWeight: 700 }}>
                              {s.ml_score !== null ? s.ml_score.toFixed(4) : 'N/A'}
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Deep Inspector if Session Selected */}
              {sessionDetail && (
                <div className="soc-panel" style={{ border: '1px solid rgba(14, 165, 233, 0.4)' }}>
                  <div className="soc-panel-header">
                    <span className="soc-panel-title">Deep Session Inspector: {sessionDetail.session.session_id}</span>
                    <span className="soc-panel-meta">SESSION DRILL-DOWN</span>
                  </div>

                  <div className="soc-grid-equal" style={{ marginBottom: 12 }}>
                    <div>
                      <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: 4 }}>CLASSIFICATION TELEMETRY</div>
                      <div>
                        Predicted Label:{' '}
                        <span className={`badge badge-${(sessionDetail.session.predicted_label || 'benign').toLowerCase()}`}>
                          {sessionDetail.session.predicted_label || 'UNCLASSIFIED'}
                        </span>
                      </div>
                      <div style={{ marginTop: 4 }}>
                        Uncalibrated ML Score:{' '}
                        <strong className="mono" style={{ color: '#38bdf8' }}>
                          {sessionDetail.session.ml_score?.toFixed(4) ?? '0.0000'}
                        </strong>
                      </div>
                    </div>

                    <div>
                      <div style={{ fontSize: '11px', color: '#94a3b8', marginBottom: 4 }}>SESSION METADATA</div>
                      <div>Source IP: <span className="mono">{sessionDetail.session.source_ip}</span></div>
                      <div>Duration: <span className="mono">{sessionDetail.session.duration_sec.toFixed(2)}s</span></div>
                      <div>Protocol: <span className="mono">{sessionDetail.session.protocol}</span></div>
                    </div>
                  </div>

                  <div style={{ fontSize: '11px', fontWeight: 600, color: '#94a3b8', marginBottom: 6 }}>
                    CHRONOLOGICAL SESSION EVENT LOG ({sessionDetail.events.length} events)
                  </div>
                  <div className="soc-table-wrapper">
                    <table className="soc-table">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Timestamp</th>
                          <th>Event Type</th>
                          <th>Port</th>
                          <th>Sensor</th>
                        </tr>
                      </thead>
                      <tbody>
                        {sessionDetail.events.map((ev) => (
                          <tr key={ev.id}>
                            <td className="mono">{ev.id}</td>
                            <td className="mono">{ev.timestamp}</td>
                            <td><span className="badge">{ev.event_type}</span></td>
                            <td className="mono">{ev.source_port}</td>
                            <td className="mono">{ev.sensor}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 4: ATTACKER ANALYSIS */}
          {activeTab === 'attackers' && (
            <div>
              <div className="soc-page-header">
                <h1 className="soc-title">Attacker Analysis & Threat Origins</h1>
                <p className="soc-subtitle">Aggregated threat activity grouped by verified origin IP address</p>
              </div>

              <div className="soc-panel">
                <div className="soc-panel-header">
                  <span className="soc-panel-title">Attacker Profiles</span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    {operator.role !== 'viewer' && (
                      <a
                        href={getExportUrl('attackers', 'csv')}
                        target="_blank"
                        rel="noreferrer"
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: '4px',
                          padding: '3px 8px',
                          backgroundColor: 'rgba(14, 165, 233, 0.15)',
                          border: '1px solid rgba(14, 165, 233, 0.4)',
                          borderRadius: '4px',
                          color: '#38bdf8',
                          fontSize: '11px',
                          textDecoration: 'none',
                          fontWeight: 600,
                        }}
                      >
                        <Download size={11} />
                        <span>Export CSV</span>
                      </a>
                    )}
                    <span className="soc-panel-meta">ORIGIN IP AGGREGATION</span>
                  </div>
                </div>
                <div className="soc-table-wrapper">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Source IP</th>
                        <th>Sessions</th>
                        <th>Login Probes</th>
                        <th>Total Commands</th>
                        <th>Total Downloads</th>
                        <th>Malicious Flags</th>
                        <th>Max ML Score</th>
                        <th>First Seen</th>
                        <th>Last Seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {attackers.map((att) => (
                        <tr key={att.source_ip}>
                          <td className="mono" style={{ color: '#38bdf8', fontWeight: 600 }}>{att.source_ip}</td>
                          <td className="mono">{att.session_count}</td>
                          <td className="mono">{att.total_login_attempts}</td>
                          <td className="mono">{att.total_commands}</td>
                          <td className="mono">{att.total_downloads}</td>
                          <td>
                            {att.has_malicious ? (
                              <span className="badge badge-malicious">YES</span>
                            ) : (
                              <span className="badge badge-benign">NO</span>
                            )}
                          </td>
                          <td className="mono">{att.max_ml_score !== null ? att.max_ml_score.toFixed(4) : 'N/A'}</td>
                          <td className="mono" style={{ color: '#94a3b8' }}>{att.first_seen}</td>
                          <td className="mono" style={{ color: '#94a3b8' }}>{att.last_seen}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB 5: ATTACK ANALYTICS */}
          {activeTab === 'analytics' && (
            <div>
              <div className="soc-page-header">
                <h1 className="soc-title">Attack Behavioral Analytics</h1>
                <p className="soc-subtitle">Correlations and feature distributions across reconstructed sessions</p>
              </div>

              <div className="soc-grid-equal">
                <div className="soc-panel">
                  <div className="soc-panel-header">
                    <span className="soc-panel-title">High-Risk Behavioral Flags</span>
                    <span className="soc-panel-meta">INDICATOR TOTALS</span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 10 }}>
                    {(() => {
                      const suspTools = sessions.filter((s) => s.has_suspicious_tool).length;
                      const rootAttempts = sessions.filter((s) => s.has_root_attempt).length;
                      const reconCmds = sessions.filter((s) => s.has_recon_command).length;
                      const downloads = sessions.filter((s) => s.downloads_count > 0).length;

                      const flags = [
                        { label: 'Suspicious Tool Invocation', count: suspTools, color: '#ef4444' },
                        { label: 'Root Priv-Esc Attempt', count: rootAttempts, color: '#f97316' },
                        { label: 'Reconnaissance Command', count: reconCmds, color: '#f59e0b' },
                        { label: 'File Download Execution', count: downloads, color: '#06b6d4' },
                      ];

                      return flags.map((f) => (
                        <div key={f.label}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 2 }}>
                            <span style={{ color: 'var(--text-muted)' }}>{f.label}</span>
                            <span className="mono" style={{ fontWeight: 700 }}>{f.count}</span>
                          </div>
                          <div style={{ height: 6, background: '#1e293b', borderRadius: 3, overflow: 'hidden' }}>
                            <div style={{ height: '100%', width: `${Math.min(f.count * 20, 100)}%`, background: f.color }}></div>
                          </div>
                        </div>
                      ));
                    })()}
                  </div>
                </div>

                <div className="soc-panel">
                  <div className="soc-panel-header">
                    <span className="soc-panel-title">Duration vs Login Attempts</span>
                    <span className="soc-panel-meta">SCATTER PLOT</span>
                  </div>
                  <div style={{ width: '100%', height: 210 }}>
                    <ResponsiveContainer width="100%" height="100%">
                      <ScatterChart margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                        <XAxis type="number" dataKey="duration_sec" name="Duration" stroke="#64748b" fontSize={10} unit="s" />
                        <YAxis type="number" dataKey="login_attempts" name="Logins" stroke="#64748b" fontSize={10} />
                        <ZAxis type="number" dataKey="commands_count" range={[40, 200]} />
                        <Tooltip
                          cursor={{ strokeDasharray: '3 3' }}
                          contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: 4, fontSize: 11 }}
                          itemStyle={{ color: '#f8fafc' }}
                        />
                        <Scatter name="Sessions" data={sessions} fill="#0ea5e9" />
                      </ScatterChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {/* Event Type Breakdown */}
              <div className="soc-panel">
                <div className="soc-panel-header">
                  <span className="soc-panel-title">Cowrie Event Stream Distribution</span>
                  <span className="soc-panel-meta">TOP PROTOCOL EVENTS</span>
                </div>
                <div className="soc-table-wrapper">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Event Type</th>
                        <th>Observed Count</th>
                      </tr>
                    </thead>
                    <tbody>
                      {distribution.map((d) => (
                        <tr key={d.event_type}>
                          <td className="mono" style={{ color: '#38bdf8' }}>{d.event_type}</td>
                          <td className="mono">{d.count.toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB 6: SECURITY ALERTS */}
          {activeTab === 'alerts' && (
            <div>
              <div className="soc-page-header">
                <h1 className="soc-title">Security Alerts Log</h1>
                <p className="soc-subtitle">Deduplicated alerts generated by heuristic rules and ML classifications</p>
              </div>

              <div className="soc-filter-bar">
                <select
                  className="soc-select"
                  value={alertSeverityFilter}
                  onChange={(e) => setAlertSeverityFilter(e.target.value)}
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="WARNING">WARNING</option>
                </select>
              </div>

              <div className="soc-panel">
                <div className="soc-panel-header">
                  <span className="soc-panel-title">Alerts Feed</span>
                  <span className="soc-panel-meta">TOTAL ALERTS ({alerts.length})</span>
                </div>
                <div className="soc-table-wrapper">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Severity</th>
                        <th>Rule Type</th>
                        <th>Session ID</th>
                        <th>Source IP</th>
                        <th>Details</th>
                        <th>Timestamp</th>
                      </tr>
                    </thead>
                    <tbody>
                      {alerts
                        .filter((a) => alertSeverityFilter === 'ALL' || a.severity === alertSeverityFilter)
                        .map((a) => (
                          <tr key={a.id}>
                            <td className="mono">{a.id}</td>
                            <td>
                              <span className={`badge badge-${a.severity.toLowerCase()}`}>{a.severity}</span>
                            </td>
                            <td style={{ fontWeight: 600 }}>{a.alert_type}</td>
                            <td className="mono" style={{ color: '#38bdf8' }}>{a.session_id.substring(0, 12)}...</td>
                            <td className="mono">{a.source_ip}</td>
                            <td>{a.details}</td>
                            <td className="mono" style={{ color: '#94a3b8' }}>{a.timestamp}</td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB 7: ML PERFORMANCE */}
          {activeTab === 'ml-perf' && (
            <div>
              <div className="soc-page-header">
                <h1 className="soc-title">Machine Learning Architecture & Benchmark</h1>
                <p className="soc-subtitle">Model specifications, exact 8-feature vector sequence, and synthetic evaluation metrics</p>
              </div>

              <div className="soc-banner">
                <div>
                  <div className="soc-banner-title">SYNTHETIC BENCHMARK DISCLAIMER</div>
                  <div className="soc-banner-desc">
                    All metrics displayed on this page are generated from simulated / synthetic distributions.
                    They <strong>MUST NOT</strong> be cited or interpreted as real-world detection efficacy or operational security guarantees.
                    Model predictions represent uncalibrated heuristic scores (tree vote ratios).
                  </div>
                </div>
              </div>

              {mlData?.available ? (
                <>
                  <div className="soc-grid-equal">
                    <div className="soc-panel">
                      <div className="soc-panel-header">
                        <span className="soc-panel-title">Model Hyperparameters</span>
                        <span className="soc-panel-meta">CONFIGURED SPECS</span>
                      </div>
                      <pre className="mono" style={{ fontSize: '11px', color: '#94a3b8', background: '#090e16', padding: 10, borderRadius: 4 }}>
                        {JSON.stringify(mlData.hyperparameters, null, 2)}
                      </pre>
                    </div>

                    <div className="soc-panel">
                      <div className="soc-panel-header">
                        <span className="soc-panel-title">Exact Feature Sequence (8 Features)</span>
                        <span className="soc-panel-meta">FEATURE VECTOR ORDER</span>
                      </div>
                      <div className="soc-table-wrapper">
                        <table className="soc-table">
                          <thead>
                            <tr>
                              <th>Index</th>
                              <th>Feature Name</th>
                            </tr>
                          </thead>
                          <tbody>
                            {mlData.feature_names?.map((f, i) => (
                              <tr key={f}>
                                <td className="mono">{i + 1}</td>
                                <td className="mono" style={{ color: '#38bdf8' }}>{f}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>

                  <div className="soc-panel">
                    <div className="soc-panel-header">
                      <span className="soc-panel-title">Synthetic Benchmark Classification Report</span>
                      <span className="soc-panel-meta">SIMULATED EVALUATION ONLY</span>
                    </div>
                    {mlData.classification_report ? (
                      <div className="soc-table-wrapper">
                        <table className="soc-table">
                          <thead>
                            <tr>
                              <th>Class</th>
                              <th>Precision</th>
                              <th>Recall</th>
                              <th>F1-Score</th>
                              <th>Support</th>
                            </tr>
                          </thead>
                          <tbody>
                            {['BENIGN', 'SUSPICIOUS', 'MALICIOUS'].map((cls) => {
                              const rep = mlData.classification_report?.[cls];
                              if (!rep) return null;
                              return (
                                <tr key={cls}>
                                  <td style={{ fontWeight: 600 }}>{cls}</td>
                                  <td className="mono">{rep.precision.toFixed(3)}</td>
                                  <td className="mono">{rep.recall.toFixed(3)}</td>
                                  <td className="mono">{rep['f1-score'].toFixed(3)}</td>
                                  <td className="mono">{rep.support}</td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div className="soc-empty">Report data not recorded</div>
                    )}
                  </div>
                </>
              ) : (
                <div className="soc-empty">
                  <div className="soc-empty-title">Model Metadata Unavailable</div>
                  <div className="soc-empty-sub">Model metadata json not found.</div>
                </div>
              )}
            </div>
          )}

          {/* TAB 8: SYSTEM HEALTH */}
          {activeTab === 'system-health' && (
            <div>
              <div className="soc-page-header">
                <h1 className="soc-title">System Health & Telemetry Diagnostics</h1>
                <p className="soc-subtitle">Safe diagnostic inspection of storage, security key availability, model files, and ingestion state</p>
              </div>

              {healthData && (
                <>
                  <div className="soc-kpi-grid">
                    <div className="soc-kpi-card">
                      <div className="soc-kpi-bar" style={{ background: healthData.database.status === 'Available' ? '#10b981' : '#ef4444' }}></div>
                      <div className="soc-kpi-label">Database Store</div>
                      <div className="soc-kpi-val" style={{ fontSize: '15px' }}>{healthData.database.status.toUpperCase()}</div>
                      <div className="soc-kpi-sub">SQLite storage</div>
                    </div>

                    <div className="soc-kpi-card">
                      <div className="soc-kpi-bar" style={{ background: healthData.hmac_key.status === 'Available' ? '#10b981' : '#ef4444' }}></div>
                      <div className="soc-kpi-label">Security Key</div>
                      <div className="soc-kpi-val" style={{ fontSize: '15px' }}>{healthData.hmac_key.status.toUpperCase()}</div>
                      <div className="soc-kpi-sub">HMAC secret key status</div>
                    </div>

                    <div className="soc-kpi-card">
                      <div className="soc-kpi-bar" style={{ background: healthData.ml_model.status === 'Available' ? '#10b981' : '#f59e0b' }}></div>
                      <div className="soc-kpi-label">Classifier Artifact</div>
                      <div className="soc-kpi-val" style={{ fontSize: '15px' }}>{healthData.ml_model.status.toUpperCase()}</div>
                      <div className="soc-kpi-sub">Random Forest model file</div>
                    </div>

                    <div className="soc-kpi-card">
                      <div className="soc-kpi-bar" style={{ background: healthData.ingestion.status === 'Available' ? '#10b981' : '#f59e0b' }}></div>
                      <div className="soc-kpi-label">Log Ingestion Source</div>
                      <div className="soc-kpi-val" style={{ fontSize: '15px' }}>
                        {healthData.ingestion.status === 'Available' ? 'ONLINE' : 'OFFLINE'}
                      </div>
                      <div className="soc-kpi-sub">Cowrie JSON event log</div>
                    </div>
                  </div>

                  <div className="soc-grid-equal">
                    <div className="soc-panel">
                      <div className="soc-panel-header">
                        <span className="soc-panel-title">Database Table Row Counts</span>
                        <span className="soc-panel-meta">VERIFIED RECORDS</span>
                      </div>
                      <div className="soc-table-wrapper">
                        <table className="soc-table">
                          <thead>
                            <tr>
                              <th>Table</th>
                              <th>Row Count</th>
                            </tr>
                          </thead>
                          <tbody>
                            <tr>
                              <td>raw_events</td>
                              <td className="mono">{String(healthData.database.details?.raw_events_count ?? 0)}</td>
                            </tr>
                            <tr>
                              <td>sessions</td>
                              <td className="mono">{String(healthData.database.details?.sessions_count ?? 0)}</td>
                            </tr>
                            <tr>
                              <td>alerts</td>
                              <td className="mono">{String(healthData.database.details?.alerts_count ?? 0)}</td>
                            </tr>
                            <tr>
                              <td>system_state</td>
                              <td className="mono">{String(healthData.database.details?.system_state_count ?? 0)}</td>
                            </tr>
                          </tbody>
                        </table>
                      </div>
                    </div>

                    <div className="soc-panel">
                      <div className="soc-panel-header">
                        <span className="soc-panel-title">Ingestion & Container Status</span>
                        <span className="soc-panel-meta">READ-ONLY AUDIT</span>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: '12px' }}>
                        <div>Log Source Status: <strong style={{ color: '#10b981' }}>{healthData.ingestion.status}</strong></div>
                        <div>Watermark Offset: <span className="mono">{healthData.ingestion.watermark_offset ?? 'None'} bytes</span></div>
                        <div>Last Synced: <span className="mono">{healthData.ingestion.last_synced ?? 'N/A'}</span></div>
                        <div style={{ marginTop: 8, paddingTop: 8, borderTop: '1px solid rgba(255,255,255,0.06)', color: '#64748b' }}>
                          Sensor Container: {healthData.container.note}
                        </div>
                      </div>
                    </div>
                  </div>
                </>
              )}
            </div>
          )}
            </motion.div>
          </AnimatePresence>
        </div>
      </main>
    </div>
  );
}

export default App;
