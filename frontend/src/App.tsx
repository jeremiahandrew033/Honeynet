import { useEffect, useState, useCallback, useRef } from 'react';
import {
  ShieldAlert,
  Eye,
  Activity,
  Radar,
  Users,
  BarChart3,
  Bell,
  Cpu,
  HeartPulse,
  RefreshCw,
  LogOut,
  Download,
  Search,
  PanelLeftClose,
  PanelLeft,
  ChevronRight,
  Maximize2,
  Minimize2,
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
  downloadExport,
  discoverDemo,
  getEnvironment,
  getAuthToken,
  setAuthToken,
  accountRestricted,
} from './api';
import { LoginView, StartupScreen, DemoBanner } from './LoginView';
import type { DemoAccount } from './LoginView';
import type { OperatorIdentity } from './api';
import { AccountSecurity } from './AccountSecurity';
import { HoneynetLogo, PulsingBadge, UtcClock } from './MotionPrimitives';
import { BlackgridWorkspace } from './BlackgridWorkspace';
import { ViewerExperience } from './ViewerExperience';
import { AdminWorkspace } from './AdminWorkspace';
import { motion, AnimatePresence, useReducedMotion } from 'motion/react';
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
  XAxis,
  YAxis,
  Tooltip,
  ScatterChart,
  Scatter,
  ZAxis,
} from 'recharts';

export function App() {
  const prefersReduced = useReducedMotion();
  const [operator, setOperator] = useState<OperatorIdentity | null>(null);
  const [securityOpen, setSecurityOpen] = useState(false);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [sessionMessage, setSessionMessage] = useState('');
  const [demoMode, setDemoMode] = useState(false);
  const [demoAccounts, setDemoAccounts] = useState<DemoAccount[]>([]);
  const [registrationEnabled, setRegistrationEnabled] = useState(false);
  const [activeTab, setActiveTab] = useState<string>('viewer');
  const [lastSync, setLastSync] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [syncError, setSyncError] = useState(false);
  const syncGeneration = useRef(0);
  const syncing = useRef(false);
  const roleRef = useRef('');
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => window.innerWidth < 1000);
  const [cmdOpen, setCmdOpen] = useState<boolean>(false);
  const [cmdSearch, setCmdSearch] = useState<string>('');
  const [commandCenterMode, setCommandCenterMode] = useState<boolean>(false);
  const [isLivePaused, setIsLivePaused] = useState<boolean>(false);

  // Data states
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [_timeline, setTimeline] = useState<TimelineBucket[]>([]);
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

  const loadAllData = useCallback(async () => {
    if (syncing.current || !['viewer', 'analyst', 'admin'].includes(roleRef.current)) return;
    const generation = syncGeneration.current;
    syncing.current = true;
    setLoading(true);
    try {
      if (roleRef.current === 'viewer') {
        const ov = await fetchOverview();
        if (generation !== syncGeneration.current) return;
        setOverview(ov);
        setSyncError(false);
        setLastSync(new Date().toISOString().substring(11, 19) + ' UTC');
        return;
      }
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

      if (generation !== syncGeneration.current) return;
      setSyncError(false);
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
      if (generation === syncGeneration.current) {
        setSyncError(true);
        console.error('Failed to load SOC telemetry:', err);
      }
    } finally {
      if (generation === syncGeneration.current) {
        syncing.current = false;
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    discoverDemo()
      .then(health => {
        setDemoMode(getEnvironment() === 'demo');
        setRegistrationEnabled(health.registration_enabled === true);
        setDemoAccounts(health.demo_mode === true && Array.isArray(health.demo_accounts) ? health.demo_accounts : []);
        if (!getAuthToken()) throw new Error('No active session');
        return fetchCurrentUser();
      })
      .then((res) => {
        roleRef.current = accountRestricted(res.operator) ? '' : res.operator.role;
        setOperator(res.operator);
        setActiveTab(res.operator.role === 'admin' ? 'admin' : res.operator.role === 'analyst' ? 'overview' : 'viewer');
        loadAllData();
      })
      .catch(() => {
        setOperator(null);
      })
      .finally(() => {
        setCheckingAuth(false);
      });

    const handleKeyDown = (e: KeyboardEvent) => {
      if (document.querySelector('.viewer-presenting') || !['admin', 'analyst'].includes(roleRef.current)) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((prev) => !prev);
      }
      if (e.key === 'Escape') {
        setCmdOpen(false);
        setCommandCenterMode(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [loadAllData]);

  // Real telemetry polling when live stream is active
  useEffect(() => {
    if (!operator || accountRestricted(operator) || isLivePaused || securityOpen) return;
    const intervalId = setInterval(() => {
      if (document.visibilityState === 'visible') {
        loadAllData();
      }
    }, 8000);
    return () => clearInterval(intervalId);
  }, [operator, isLivePaused, securityOpen, loadAllData]);

  const clearSession = useCallback(() => {
      roleRef.current = '';
      syncGeneration.current += 1;
      syncing.current = false;
      setLoading(false); setOperator(null); setDemoMode(false); setSecurityOpen(false);
      setOverview(null); setTimeline([]); setEvents([]); setSessions([]); setSessionDetail(null);
      setAttackers([]); setDistribution([]); setAlerts([]); setMlData(null); setHealthData(null);
      setSyncError(false); setLastSync(''); setActiveTab('viewer'); setCmdOpen(false); setCommandCenterMode(false);
  }, []);
  useEffect(() => {
    const expire = () => { clearSession(); setSessionMessage('Your session has expired or was revoked. Please sign in again.'); };
    window.addEventListener('honeynet-session-ended', expire);
    return () => window.removeEventListener('honeynet-session-ended', expire);
  }, [clearSession]);

  const handleLogout = async () => {
    setSessionMessage('');
    setSecurityOpen(false);
    roleRef.current = '';
    syncGeneration.current += 1;
    syncing.current = false;
    setLoading(false);
    try { await logout(); } catch (error) {
      console.error('Server sign-out failed:', error);
    } finally {
      syncGeneration.current += 1;
      syncing.current = false;
      setLoading(false);
      setOperator(null);
      setDemoMode(false);
      setOverview(null);
      setTimeline([]);
      setEvents([]);
      setSessions([]);
      setSessionDetail(null);
      setAttackers([]);
      setDistribution([]);
      setAlerts([]);
      setMlData(null);
      setHealthData(null);
      setSyncError(false);
      setLastSync('');
      setActiveTab('viewer');
      setCmdOpen(false);
      setCommandCenterMode(false);
    }
  };

  const handleSelectSession = async (sessId: string) => {
    const generation = syncGeneration.current;
    try {
      const detail = await fetchSessionDetail(sessId);
      if (generation === syncGeneration.current) setSessionDetail(detail);
    } catch (err) {
      console.error('Failed to load session detail', err);
    }
  };

  const toggleFullscreenCommandCenter = () => {
    setCommandCenterMode((prev) => !prev);
  };

  if (checkingAuth) {
    return <StartupScreen />;
  }

  if (!operator) {
    return (
      <LoginView demoMode={false} demoAccounts={demoAccounts} sessionMessage={sessionMessage} registrationEnabled={registrationEnabled}
        onSuccess={(user) => {
          setSessionMessage('');
          setDemoMode(getEnvironment() === 'demo');
          roleRef.current = accountRestricted(user) ? '' : user.role;
          setOperator(user);
          setActiveTab(user.role === 'admin' ? 'admin' : user.role === 'analyst' ? 'overview' : 'viewer');
          loadAllData();
        }}
      />
    );
  }

  if (securityOpen || accountRestricted(operator)) {
    return <AccountSecurity operator={operator} demoMode={demoMode} onBack={() => setSecurityOpen(false)}
      onSignOut={() => void handleLogout()} onComplete={() => { setAuthToken(null); clearSession(); setSessionMessage('Account security updated. Sign in again.'); }} />;
  }

  if (operator.role !== 'analyst' && operator.role !== 'admin') {
    return (
      <div className="blackgrid-bg viewer-role-shell">
        {demoMode && <DemoBanner />}
        <header className="viewer-role-header">
          <div className="viewer-role-brand"><HoneynetLogo size={32} animated={!prefersReduced} /><div><strong>HONEYNET</strong><span>Visitor experience</span></div></div>
          <div className="viewer-role-actions"><span>Signed in as {operator.username} · Viewer</span><button type="button" className="viewer-button" onClick={()=>setSecurityOpen(true)}>Account security</button><button type="button" className="viewer-button" onClick={() => void handleLogout()}><LogOut size={16} /> Sign out</button></div>
        </header>
        <ViewerExperience demoMode={demoMode} overview={overview} sessions={[]} alerts={[]} lastSync={lastSync} syncError={syncError} onRetry={() => void loadAllData()} paused={isLivePaused} />
      </div>
    );
  }

  const dbOnline = healthData?.database.status === 'Available';
  const mlOnline = healthData?.ml_model.status === 'Available';
  const logOnline = healthData?.ingestion.status === 'Available';

  const navCategories = [
    {
      title: 'COMMAND',
      items: [
        { id: 'viewer', label: 'Project Overview', icon: Eye },
        { id: 'overview', label: 'Technical Workspace', icon: BarChart3 },
        { id: 'live-events', label: 'Threat Monitoring', icon: Activity, badge: events.length > 0 ? `${events.length}` : undefined },
        { id: 'threat-detection', label: 'Investigations', icon: Radar },
      ],
    },
    {
      title: 'INTELLIGENCE',
      items: [
        { id: 'attackers', label: 'Threat Origins', icon: Users },
        { id: 'analytics', label: 'Behavior Analytics', icon: ShieldAlert },
        {
          id: 'alerts',
          label: 'Security Alerts',
          icon: Bell,
          badge: alerts.filter((a) => a.severity === 'CRITICAL').length > 0 ? 'CRIT' : undefined,
        },
      ],
    },
    {
      title: 'DIAGNOSTICS',
      items: [
        { id: 'ml-perf', label: 'ML Classifier', icon: Cpu },
        { id: 'system-health', label: 'System Health', icon: HeartPulse },
      ],
    },
  ];

  if (operator.role === 'admin') navCategories.unshift({
    title: 'ADMINISTRATION',
    items: [{ id: 'admin', label: 'Administration', icon: Users, badge: undefined }],
  });
  const allNavItems = navCategories.flatMap((c) => c.items);
  const filteredCmdItems = allNavItems.filter(
    (item) =>
      item.label.toLowerCase().includes(cmdSearch.toLowerCase()) ||
      item.id.toLowerCase().includes(cmdSearch.toLowerCase())
  );

  return (
    <div className="app-container blackgrid-bg">
      <div className="fui-scanlines" />

      {/* Compact Collapsible Sidebar (66px collapsed / 224px expanded) */}
      <motion.aside
        className={`soc-sidebar ${sidebarCollapsed ? 'collapsed' : 'expanded'}`}
        initial={false}
        animate={{ width: sidebarCollapsed ? 66 : 224 }}
        transition={prefersReduced ? { duration: 0 } : motionTokens.spring.snappy}
      >
        <div className="soc-brand">
          <div className="soc-brand-main">
            <HoneynetLogo size={28} animated={!prefersReduced} />
            {!sidebarCollapsed && (
              <div className="soc-brand-text">
                <span className="soc-brand-title">
                  HONEYNET <span className="soc-brand-badge">BG</span>
                </span>
                <span className="soc-brand-sub">Cyber Intel SOC</span>
              </div>
            )}
          </div>
          <button
            type="button"
            className="soc-toggle-btn"
            onClick={() => setSidebarCollapsed((p) => !p)}
            title={sidebarCollapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {sidebarCollapsed ? <PanelLeft size={14} /> : <PanelLeftClose size={14} />}
          </button>
        </div>

        <nav className="soc-nav-container" aria-label="Primary SOC Navigation">
          {navCategories.map((cat) => (
            <div key={cat.title} className="soc-nav-group">
              {!sidebarCollapsed && <div className="soc-nav-section-title">{cat.title}</div>}
              {cat.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <motion.button
                    type="button"
                    key={item.id}
                    className={`soc-nav-item ${isActive ? 'active' : ''}`}
                    onClick={() => setActiveTab(item.id)}
                    whileTap={prefersReduced ? undefined : { scale: 0.98 }}
                    aria-label={item.label}
                    aria-current={isActive ? 'page' : undefined}
                    title={sidebarCollapsed ? item.label : undefined}
                    style={{ background: isActive ? undefined : 'transparent', textAlign: 'left', width: '100%' }}
                  >
                    {isActive && (
                      <motion.div
                        layoutId="activeNavIndicator"
                        style={{
                          position: 'absolute',
                          left: 0,
                          top: '12%',
                          bottom: '12%',
                          width: '3px',
                          backgroundColor: '#00D9FF',
                          boxShadow: '0 0 8px #00D9FF',
                        }}
                        transition={prefersReduced ? { duration: 0 } : motionTokens.spring.snappy}
                      />
                    )}
                    <Icon className="soc-nav-icon" />
                    {!sidebarCollapsed && (
                      <>
                        <span style={{ flex: 1 }}>{item.label}</span>
                        {item.badge && <span className="soc-nav-badge">{item.badge}</span>}
                      </>
                    )}
                  </motion.button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="soc-sidebar-footer">
          <div className="soc-operator-card" title={`${operator.username} (${operator.role})`}>
            <div className="soc-operator-avatar">
              {operator.username.substring(0, 2).toUpperCase()}
            </div>
            {!sidebarCollapsed && (
              <div className="soc-operator-info" style={{ flex: 1 }}>
                <span className="soc-operator-name">{operator.username}</span>
                <span className="soc-operator-role">{operator.role}</span>
              </div>
            )}
          </div>

          {!sidebarCollapsed && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
              <div className="soc-telemetry-item">
                <span>DATABASE:</span>
                <span className="soc-telemetry-val" style={{ color: dbOnline ? '#00FF9C' : '#FF3158' }}>
                  {healthData ? (dbOnline ? 'ONLINE' : 'OFFLINE') : 'SYNCING'}
                </span>
              </div>
              <div className="soc-telemetry-item">
                <span>RF ENGINE:</span>
                <span className="soc-telemetry-val" style={{ color: mlOnline ? '#00FF9C' : '#FFB020' }}>
                  {healthData ? (mlOnline ? 'READY' : 'UNLOADED') : 'SYNCING'}
                </span>
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={handleLogout}
            className="mono"
            style={{
              width: '100%',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '6px',
              padding: '5px',
              backgroundColor: 'rgba(255, 49, 88, 0.1)',
              border: '1px solid rgba(255, 49, 88, 0.35)',
              borderRadius: '2px',
              color: '#FF3158',
              fontSize: '10.5px',
              fontWeight: 700,
              cursor: 'pointer',
            }}
            title="Sign Out"
          >
            <LogOut size={12} />
            {!sidebarCollapsed && <span>SIGN OUT</span>}
          </button>
        </div>
      </motion.aside>

      {/* Main Content Area */}
      <main className="soc-main">
        {demoMode && <DemoBanner />}
        {/* Slim Technical HUD Header */}
        <header className="soc-header">
          <div className="soc-header-left">
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span className="mono" style={{ fontSize: '12px', fontWeight: 800, color: '#fff', letterSpacing: '0.1em' }}>
                HONEYNET // BLACKGRID
              </span>
              <span className={`soc-tag ${dbOnline ? 'soc-tag-success' : 'soc-tag-danger'}`}>
                <PulsingBadge color={dbOnline ? '#00FF9C' : '#FF3158'} size={5} />
                <span>DB: {healthData ? (dbOnline ? 'ONLINE' : 'OFFLINE') : '...'}</span>
              </span>
              <span className={`soc-tag ${logOnline ? 'soc-tag-primary' : 'soc-tag-warning'}`}>
                <span>LOG: {healthData ? (logOnline ? 'AVAILABLE' : 'UNAVAILABLE') : '...'}</span>
              </span>
              <span className={`soc-tag ${mlOnline ? 'soc-tag-success' : 'soc-tag-warning'}`}>
                <span>RF: {healthData ? (mlOnline ? 'LOADED' : 'MISSING') : '...'}</span>
              </span>
            </div>

            <button type="button" className="soc-cmd-btn" onClick={() => setCmdOpen(true)} style={{ whiteSpace: 'nowrap' }}>
              <Search size={12} />
              <span>SEARCH</span>
              <span className="soc-kbd">Ctrl+K</span>
            </button>
          </div>

          <div className="soc-header-right">
            <button type="button" className="viewer-button" onClick={()=>setSecurityOpen(true)}>Account security</button>
            <UtcClock />
            <span className="soc-tag soc-tag-primary" style={{ textTransform: 'uppercase' }}>
              {operator.username} [{operator.role}]
            </span>
            <button
              type="button"
              onClick={toggleFullscreenCommandCenter}
              className="soc-btn-refresh"
              style={{ borderColor: 'rgba(0, 217, 255, 0.45)', color: '#00D9FF' }}
              title="Toggle Fullscreen Command Center"
            >
              <Maximize2 size={12} />
              <span>FULLSCREEN</span>
            </button>
            <button type="button" className="soc-btn-refresh" onClick={loadAllData} disabled={loading} title={`Last synced: ${lastSync || 'Pending'}`}>
              <RefreshCw size={12} className={loading ? 'spin' : ''} />
              <span>{loading ? 'SYNCING' : 'SYNC'}</span>
            </button>
          </div>
        </header>

        {/* Global Command Palette Modal (Ctrl+K) */}
        <AnimatePresence>
          {cmdOpen && (
            <motion.div
              className="cmd-modal-backdrop"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setCmdOpen(false)}
            >
              <motion.div
                className="cmd-modal"
                initial={{ scale: 0.97, opacity: 0, y: -8 }}
                animate={{ scale: 1, opacity: 1, y: 0 }}
                exit={{ scale: 0.97, opacity: 0, y: -8 }}
                transition={{ duration: 0.16 }}
                onClick={(e) => e.stopPropagation()}
              >
                <span className="hud-corner-bracket hud-top-left" />
                <span className="hud-corner-bracket hud-top-right" />
                <span className="hud-corner-bracket hud-bottom-left" />
                <span className="hud-corner-bracket hud-bottom-right" />
                <input
                  type="text"
                  className="cmd-search-input"
                  placeholder="Jump to module or execute workspace action..."
                  autoFocus
                  value={cmdSearch}
                  onChange={(e) => setCmdSearch(e.target.value)}
                />
                <div className="cmd-list">
                  {filteredCmdItems.map((item) => {
                    const Icon = item.icon;
                    return (
                      <div
                        key={item.id}
                        className={`cmd-item ${activeTab === item.id ? 'selected' : ''}`}
                        onClick={() => {
                          setActiveTab(item.id);
                          setCmdOpen(false);
                          setCmdSearch('');
                        }}
                      >
                        <Icon size={14} style={{ color: '#00D9FF' }} />
                        <span style={{ flex: 1 }}>{item.label}</span>
                        <ChevronRight size={13} style={{ color: '#526B7D' }} />
                      </div>
                    );
                  })}
                  <div
                    className="cmd-item"
                    onClick={() => {
                      setCmdOpen(false);
                      setCommandCenterMode((p) => !p);
                    }}
                  >
                    <Maximize2 size={14} style={{ color: '#00FF9C' }} />
                    <span style={{ flex: 1 }}>Toggle Fullscreen Command Center</span>
                    <span className="soc-kbd">FUI</span>
                  </div>
                  <div
                    className="cmd-item"
                    onClick={() => {
                      setCmdOpen(false);
                      loadAllData();
                    }}
                  >
                    <RefreshCw size={14} style={{ color: '#00D9FF' }} />
                    <span style={{ flex: 1 }}>Force Telemetry Resync</span>
                    <span className="soc-kbd">API</span>
                  </div>
                  {filteredCmdItems.length === 0 && (
                    <div className="mono" style={{ padding: '20px', textAlign: 'center', color: '#526B7D', fontSize: '11px' }}>
                      NO MATCHING COMMANDS
                    </div>
                  )}
                </div>
              </motion.div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Fullscreen Command Center Mode */}
        <AnimatePresence>
          {commandCenterMode && (
            <motion.div
              className="command-center-overlay blackgrid-bg"
              initial={{ opacity: 0, scale: 0.99 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.99 }}
              transition={{ duration: 0.22 }}
            >
              <div className="fui-scanlines" />
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '6px 12px',
                  border: '1px solid rgba(0, 217, 255, 0.3)',
                  background: 'rgba(6, 13, 20, 0.94)',
                  flexShrink: 0,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <HoneynetLogo size={26} animated={!prefersReduced} />
                  <span className="mono" style={{ fontSize: '13px', fontWeight: 800, color: '#fff', letterSpacing: '0.1em' }}>
                    HONEYNET // BLACKGRID FULLSCREEN COMMAND CENTER
                  </span>
                  <span className={`soc-tag ${dbOnline ? 'soc-tag-success' : 'soc-tag-danger'}`}>
                    DB: {dbOnline ? 'ONLINE' : 'OFFLINE'}
                  </span>
                  <span className={`soc-tag ${mlOnline ? 'soc-tag-primary' : 'soc-tag-warning'}`}>
                    RF: {mlOnline ? 'LOADED' : 'UNLOADED'}
                  </span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <UtcClock />
                  <button
                    type="button"
                    onClick={loadAllData}
                    disabled={loading}
                    className="soc-btn-refresh"
                  >
                    <RefreshCw size={12} className={loading ? 'spin' : ''} />
                    <span>SYNC</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setCommandCenterMode(false)}
                    className="soc-btn-refresh"
                    style={{
                      borderColor: 'rgba(255, 49, 88, 0.5)',
                      color: '#FF3158',
                      background: 'rgba(255, 49, 88, 0.12)',
                    }}
                  >
                    <Minimize2 size={12} />
                    <span>EXIT FULLSCREEN [ESC]</span>
                  </button>
                </div>
              </div>

              <div style={{ flex: 1, minHeight: 0 }}>
                <BlackgridWorkspace
                  overview={overview}
                  events={events}
                  sessions={sessions}
                  attackers={attackers}
                  alerts={alerts}
                  healthData={healthData}
                  sessionDetail={sessionDetail}
                  onSelectSession={handleSelectSession}
                  onCloseSessionDetail={() => setSessionDetail(null)}
                  isLivePaused={isLivePaused}
                  onToggleLivePause={() => setIsLivePaused((p) => !p)}
                />
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Viewport Router */}
        <div className={`soc-content ${activeTab === 'overview' ? 'blackgrid-viewport' : ''}`}>
          <AnimatePresence mode="wait">
            <motion.div
              key={activeTab}
              variants={prefersReduced ? undefined : pageVariants}
              initial={prefersReduced ? false : 'initial'}
              animate={prefersReduced ? false : 'animate'}
              exit={prefersReduced ? undefined : 'exit'}
              style={{
                width: '100%',
                height: activeTab === 'overview' ? '100%' : 'auto',
                minHeight: 0,
              }}
            >
              {activeTab === 'viewer' && (
                <ViewerExperience demoMode={demoMode}
                  overview={overview}
                  sessions={sessions}
                  alerts={alerts}
                  lastSync={lastSync}
                  syncError={syncError}
                  onRetry={() => void loadAllData()}
                  paused={isLivePaused}
                  onOpenAnalyst={() => setActiveTab('overview')}
                />
              )}

              {operator.role === 'admin' && activeTab === 'admin' && <AdminWorkspace username={operator.username} />}

              {/* TAB 1: BLACKGRID 3-COLUMN INTELLIGENCE COMMAND CENTER */}
              {activeTab === 'overview' && (
                <BlackgridWorkspace
                  overview={overview}
                  events={events}
                  sessions={sessions}
                  attackers={attackers}
                  alerts={alerts}
                  healthData={healthData}
                  sessionDetail={sessionDetail}
                  onSelectSession={handleSelectSession}
                  onCloseSessionDetail={() => setSessionDetail(null)}
                  onNavigateTab={setActiveTab}
                  isLivePaused={isLivePaused}
                  onToggleLivePause={() => setIsLivePaused((p) => !p)}
                />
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
                    {(operator.role === 'analyst' || operator.role === 'admin') && (
                      <button
                        type="button"
                        onClick={() => { void downloadExport('attackers', 'csv').then(result => { if (result.truncated) window.alert(`Export limited to ${result.rowCount ?? '1000'} rows. The file contains a subset of the records.`); }).catch(error => window.alert(error instanceof Error && error.message.includes('HTTP 413') ? 'Export exceeds the size limit. Use the API with a smaller row limit.' : 'Export failed. Check your connection and permissions.')); }}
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
                      </button>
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
