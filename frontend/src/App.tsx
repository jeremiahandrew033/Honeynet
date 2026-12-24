import { SessionInspector, type Inspection } from './SessionInspector';
import { Intelligence, SensorStatus } from './Intelligence';
import { LiveEventsView } from './LiveEventsView';
import { SessionsTableView } from './SessionsTableView';
import { AttackersTableView } from './AttackersTableView';
import { lazy, Suspense, useEffect, useState, useCallback, useMemo, useRef } from 'react';
import {
  LogOut,
  RefreshCw,
  Search,
  Maximize2,
  Minimize2,
  Menu,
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
  clearAuthState,
  accountRestricted,
  subscribeLiveEvents,
} from './api';
import { LoginView, StartupScreen, DemoBanner } from './LoginView';
import type { DemoAccount } from './LoginView';
import type { OperatorIdentity } from './api';

import { HoneynetLogo, PulsingBadge, UtcClock } from './MotionPrimitives';
import { SidebarNav } from './SidebarNav';
import { buildNavCategories, resolveNavRoute } from './navConfig';





import { motion, AnimatePresence, useReducedMotion } from 'motion/react';
import { pageVariants } from './motion';
import type {
  OverviewData,
  TimelineBucket,
  LiveEvent,
  SessionRecord,
  SessionDetail,
  AttackerSummary,
  EventTypeDistribution,
  AlertRecord,
  MLPerformanceData,
  SystemHealthData,
} from './types';
import {
  ResponsiveContainer,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  ScatterChart,
  Scatter,
  ZAxis,
} from 'recharts';
import { chartAxisProps, chartMargin, chartPalette } from './chartTheme';
import { ChartTooltip } from './ChartTooltip';

const BlackgridWorkspace = lazy(() => import('./BlackgridWorkspace').then(module => ({ default: module.BlackgridWorkspace })));
const ViewerExperience = lazy(() => import('./ViewerExperience').then(module => ({ default: module.ViewerExperience })));
const AdminWorkspace = lazy(() => import('./AdminWorkspace').then(module => ({ default: module.AdminWorkspace })));
const AlertWorkspace = lazy(() => import('./AlertWorkspace').then(module => ({ default: module.AlertWorkspace })));
const CommandPalette = lazy(() => import('./CommandPalette').then(module => ({ default: module.CommandPalette })));
const AccountSecurity = lazy(() => import('./AccountSecurity').then(module => ({ default: module.AccountSecurity })));

export function App() {
  // Keep session bootstrap and navigation outside lazy workspace boundaries.
  return <WorkspaceApp />;
}

function WorkspaceLoading() {
  return <div className="workspace-notice" role="status">Loading workspace…</div>;
}

function WorkspaceApp() {
  const prefersReduced = useReducedMotion();
  const [operator, setOperator] = useState<OperatorIdentity | null>(null);
  const [securityOpen, setSecurityOpen] = useState(false);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [startupError, setStartupError] = useState(false);
  const [startupAttempt, setStartupAttempt] = useState(0);
  const [sessionMessage, setSessionMessage] = useState('');
  const [demoMode, setDemoMode] = useState(false);
  const [demoAccounts, setDemoAccounts] = useState<DemoAccount[]>([]);
  const [registrationEnabled, setRegistrationEnabled] = useState(false);
  const [activeTab, setActiveTab] = useState<string>('viewer');
  const [lastSync, setLastSync] = useState<string>('');
  const [syncMode, setSyncMode] = useState<'idle' | 'manual' | 'automatic'>('idle');
  const loading = syncMode !== 'idle';
  const manualSync = syncMode === 'manual';
  const [syncError, setSyncError] = useState(false);
  const syncGeneration = useRef(0);
  const syncing = useRef(false);
  const sessionRequest = useRef(0);
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [sessionNotice,setSessionNotice] = useState('');
  const roleRef = useRef('');
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('honeynet_sidebar_collapsed');
      if (saved !== null) return saved === '1';
    } catch { /* ignore storage errors */ }
    return window.innerWidth < 1024;
  });
  const [mobileNavOpen, setMobileNavOpen] = useState<boolean>(false);
  const mobileMenuBtnRef = useRef<HTMLButtonElement | null>(null);

  const handleToggleCollapse = useCallback(() => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try { localStorage.setItem('honeynet_sidebar_collapsed', next ? '1' : '0'); } catch { /* ignore */ }
      return next;
    });
  }, []);

  const navigateToTab = useCallback((tabId: string) => {
    setActiveTab(tabId);
    if (window.location.hash !== `#${tabId}`) {
      window.history.pushState(null, '', `#${tabId}`);
    }
  }, []);
  const [cmdOpen, setCmdOpen] = useState<boolean>(false);
  const [commandCenterMode, setCommandCenterMode] = useState<boolean>(false);
  const [isLivePaused, setIsLivePaused] = useState<boolean>(false);

  // Data states
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [timeline, setTimeline] = useState<TimelineBucket[]>([]);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [sessionDetail, setSessionDetail] = useState<SessionDetail | null>(null);
  const [attackers, setAttackers] = useState<AttackerSummary[]>([]);
  const [distribution, setDistribution] = useState<EventTypeDistribution[]>([]);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [mlData, setMlData] = useState<MLPerformanceData | null>(null);
  const [healthData, setHealthData] = useState<SystemHealthData | null>(null);

  // Filters
  const [eventFilterType, setEventFilterType] = useState<string>('ALL');
  const [eventSearchIp, setEventSearchIp] = useState<string>('');
  const [sessionLabelFilter, setSessionLabelFilter] = useState<string>('ALL');
  const [sessionSearchIp, setSessionSearchIp] = useState<string>('');
  const [attackerSearchIp, setAttackerSearchIp] = useState<string>('');

  const loadAllData = useCallback(async (mode: 'manual' | 'automatic' = 'automatic') => {
    if (syncing.current || !['viewer', 'analyst', 'admin'].includes(roleRef.current)) return;
    const generation = syncGeneration.current;
    syncing.current = true;
    setSyncMode(mode);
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
        setSyncMode('idle');
      }
    }
  }, []);

  useEffect(() => {
    let active = true;
    discoverDemo()
      .then(health => {
        if (!active) return null;
        setDemoMode(getEnvironment() === 'demo');
        setRegistrationEnabled(health.registration_enabled === true);
        setDemoAccounts(health.demo_mode === true && Array.isArray(health.demo_accounts) ? health.demo_accounts : []);
        return fetchCurrentUser();
      })
      .then((res) => {
        if (!active || !res) return;
        roleRef.current = accountRestricted(res.operator) ? '' : res.operator.role;
        setOperator(res.operator);
        const initialHash = window.location.hash.replace(/^#/, '');
        const defaultTab = res.operator.role === 'admin' ? 'admin' : res.operator.role === 'analyst' ? 'overview' : 'viewer';
        const allowedAnalyst = ['overview', 'live-events', 'threat-detection', 'ai-review', 'attackers', 'analytics', 'alerts', 'ml-perf', 'system-health'];
        const allowed = res.operator.role === 'admin' ? [...allowedAnalyst, 'admin'] : res.operator.role === 'analyst' ? allowedAnalyst : ['viewer'];
        setActiveTab(allowed.includes(initialHash) ? initialHash : defaultTab);
        loadAllData();
      })
      .catch((err:unknown) => {
        if (!active) return;
        setOperator(null);
        // An unauthenticated response is expected; transport failures are not.
        setStartupError(!(err instanceof Error && err.message.includes('HTTP 401')));
      })
      .finally(() => {
        if (active) setCheckingAuth(false);
      });

    const handleKeyDown = (e: KeyboardEvent) => {
      if (document.querySelector('.viewer-presenting, .inv-drawer[open]') || !['admin', 'analyst'].includes(roleRef.current)) return;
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
    return () => { active = false; window.removeEventListener('keydown', handleKeyDown); };
  }, [loadAllData,startupAttempt]);

  // Real-time SSE event streaming (analyst/admin) with deduplication and bounded 500-event buffer
  useEffect(() => {
    if (!operator || accountRestricted(operator) || isLivePaused || securityOpen) return;
    if (!['admin', 'analyst'].includes(operator.role)) return;
    const unsubscribe = subscribeLiveEvents({
      onEvent: (incoming) => {
        const ev = incoming as unknown as LiveEvent;
        setEvents((prev) => {
          if (prev.some((p) => p.id === ev.id)) return prev;
          return [ev, ...prev].slice(0, 500);
        });
        setLastSync(new Date().toISOString().substring(11, 19) + ' UTC');
      },
    });
    return () => unsubscribe();
  }, [operator, isLivePaused, securityOpen]);

  const technicalView = activeTab === 'overview' || commandCenterMode;
  const pollIntervalMs = technicalView ? 1000 : 8000;
  useEffect(() => {
    if (!operator || accountRestricted(operator) || isLivePaused || securityOpen) return;
    const intervalId = setInterval(() => {
      if (document.visibilityState === 'visible') {
        loadAllData();
      }
    }, pollIntervalMs);
    return () => clearInterval(intervalId);
  }, [operator, isLivePaused, securityOpen, loadAllData, pollIntervalMs]);

  const clearSession = useCallback(() => {
      roleRef.current = '';
      syncGeneration.current += 1;
      sessionRequest.current += 1;
      setSessionNotice('');
      setEventFilterType('ALL');setEventSearchIp('');setSessionLabelFilter('ALL');setSessionSearchIp('');setAttackerSearchIp('');setIsLivePaused(false);setMobileNavOpen(false);
      syncing.current = false;
      setSyncMode('idle');
      setInspection(null);
      setOperator(null); setDemoMode(false); setSecurityOpen(false);
      setOverview(null); setTimeline([]); setEvents([]); setSessions([]); setSessionDetail(null);
      setAttackers([]); setDistribution([]); setAlerts([]); setMlData(null); setHealthData(null);
      setSyncError(false); setLastSync(''); setActiveTab('viewer'); setCmdOpen(false); setCommandCenterMode(false);
      // A new operator must not inherit this workspace's route on reload.
      if (window.location.hash) {
        window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search);
      }
  }, []);
  useEffect(() => {
    const expire = () => { clearSession(); setSessionMessage('Your session has expired or was revoked. Please sign in again.'); };
    window.addEventListener('honeynet-session-ended', expire);
    return () => window.removeEventListener('honeynet-session-ended', expire);
  }, [clearSession]);

  const handleLogout = async () => {
    setSessionMessage('');
    try {
      await logout();
      clearSession();
    } catch (error) {
      console.error('Server sign-out failed:', error);
      // A 401 already clears the UI through honeynet-session-ended.
      if (!(error instanceof Error && error.message.includes('HTTP 401'))) {
        window.alert('Sign-out could not be confirmed. Retry when the server is reachable.');
      }
    }
  };

  const closeSessionDetail = () => { sessionRequest.current++;setSessionDetail(null);setSessionNotice(''); };
  const handleSelectSession = async (sessId: string) => {
    const generation = syncGeneration.current;
    const requestId = ++sessionRequest.current;
    setSessionDetail(null);setSessionNotice('Loading recorded session…');
    try {
      const detail = await fetchSessionDetail(sessId);
      if (generation === syncGeneration.current && requestId === sessionRequest.current) {setSessionDetail(detail);setSessionNotice('');}
    } catch {
      if (generation === syncGeneration.current && requestId === sessionRequest.current) setSessionNotice('Session could not be loaded. It may no longer be available. Select a session to retry.');
    }
  };

  const toggleFullscreenCommandCenter = () => {
    setCommandCenterMode((prev) => !prev);
  };

  const criticalAlertCount = useMemo(() => alerts.filter((a) => a.severity === 'CRITICAL').length, [alerts]);
  const operatorRole = operator?.role ?? 'viewer';
  const navCategories = useMemo(
    () => buildNavCategories(operatorRole, events.length, criticalAlertCount),
    [operatorRole, events.length, criticalAlertCount],
  );
  const allNavItems = useMemo(() => navCategories.flatMap((c) => c.items), [navCategories]);
  const currentRoute = useMemo(() => resolveNavRoute(activeTab, navCategories), [activeTab, navCategories]);

  useEffect(() => {
    const onHash = () => {
      const h = window.location.hash.replace(/^#/, '');
      if (h && allNavItems.some((i) => i.id === h)) {
        setInspection(null);
        setActiveTab(h);
      }
    };
    window.addEventListener('hashchange', onHash);
    window.addEventListener('popstate', onHash);
    return () => {
      window.removeEventListener('hashchange', onHash);
      window.removeEventListener('popstate', onHash);
    };
  }, [allNavItems]);

  if (checkingAuth) {
    return <StartupScreen />;
  }
  if (startupError) return <StartupScreen unavailable onRetry={()=>{setStartupError(false);setCheckingAuth(true);setStartupAttempt(v=>v+1);}}/>;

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
    return <Suspense fallback={<StartupScreen />}><AccountSecurity operator={operator} demoMode={demoMode} onBack={() => setSecurityOpen(false)}
      onSignOut={() => void handleLogout()} onComplete={() => { clearAuthState(); clearSession(); setSessionMessage('Account security updated. Sign in again.'); }} /></Suspense>;
  }

  if (operator.role !== 'analyst' && operator.role !== 'admin') {
    return (
      <div className="blackgrid-bg viewer-role-shell">
        {demoMode && <DemoBanner />}
        <header className="viewer-role-header">
          <div className="viewer-role-brand"><HoneynetLogo size={32} animated={!prefersReduced} /><div><strong>HONEYNET</strong><span>Visitor experience</span></div></div>
          <div className="viewer-role-actions"><span>Signed in as {operator.username} · Viewer</span><button type="button" className="viewer-button" onClick={()=>setSecurityOpen(true)}>Account security</button><button type="button" className="viewer-button" onClick={() => void handleLogout()}><LogOut size={16} /> Sign out</button></div>
        </header>
        <Suspense fallback={<WorkspaceLoading />}><ViewerExperience demoMode={demoMode} overview={overview} sessions={[]} alerts={[]} lastSync={lastSync} syncError={syncError} onRetry={() => void loadAllData()} paused={isLivePaused} /></Suspense>
      </div>
    );
  }

  const dbOnline = healthData?.database.status === 'Available';
  const mlOnline = healthData?.ml_model.status === 'Available';
  const logOnline = healthData?.ingestion.status === 'Available';

  return (
    <div className="app-container blackgrid-bg">
      <div className="fui-scanlines" />

      <SidebarNav
        categories={navCategories}
        activeTab={activeTab}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileNavOpen}
        operator={operator}
        dbOnline={dbOnline}
        mlOnline={mlOnline}
        healthLoaded={Boolean(healthData)}
        onSelectTab={navigateToTab}
        onToggleCollapse={handleToggleCollapse}
        onCloseMobile={() => setMobileNavOpen(false)}
        onOpenSecurity={() => setSecurityOpen(true)}
        onSignOut={() => void handleLogout()}
        mobileTriggerRef={mobileMenuBtnRef}
      />

      {/* Main Content Area */}
      <main className="soc-main">
        {demoMode && <DemoBanner />}
        {/* Top Navigation Bar (56px) */}
        <header className="soc-header">
          <div className="soc-header-left">
            <button
              ref={mobileMenuBtnRef}
              type="button"
              className="soc-toggle-btn soc-mobile-menu-btn"
              onClick={() => setMobileNavOpen((p) => !p)}
              aria-label="Open navigation menu"
              aria-expanded={mobileNavOpen}
              aria-controls="soc-primary-sidebar"
            >
              <Menu size={18} />
            </button>
            <nav className="soc-breadcrumb" aria-label="Breadcrumb">
              <span>{currentRoute.category}</span>
              <span className="soc-breadcrumb-sep" aria-hidden="true">/</span>
              <span className="soc-breadcrumb-current">{currentRoute.label}</span>
            </nav>
          </div>

          <div className="soc-header-right">
            <span className={`soc-tag ${!healthData ? '' : dbOnline ? 'soc-tag-success' : 'soc-tag-danger'}`}>
              <PulsingBadge key={healthData?.database.status ?? 'waiting'} color={!healthData ? 'var(--ds-text-muted)' : dbOnline ? '#22C55E' : '#F43F5E'} size={5} />
              <span>DB: {healthData ? (dbOnline ? 'ONLINE' : 'OFFLINE') : '…'}</span>
            </span>
            <span className={`soc-tag ${logOnline ? 'soc-tag-primary' : 'soc-tag-warning'}`}>
              <span>LOG: {healthData ? (logOnline ? 'ACTIVE' : 'OFFLINE') : '…'}</span>
            </span>
            <span className={`soc-tag ${mlOnline ? 'soc-tag-success' : 'soc-tag-warning'}`}>
              <span>ML: {healthData ? (mlOnline ? 'LOADED' : 'UNLOADED') : '…'}</span>
            </span>
            <UtcClock />
            <button type="button" className="soc-cmd-btn" onClick={() => setCmdOpen(true)} aria-label="Open command palette">
              <Search size={14} />
              <span>Search</span>
              <span className="soc-kbd">Ctrl+K</span>
            </button>
            <button
              type="button"
              onClick={toggleFullscreenCommandCenter}
              className="soc-btn-refresh"
              title="Toggle Fullscreen Command Center"
              aria-label="Toggle Fullscreen Command Center"
            >
              <Maximize2 size={14} />
              <span>Fullscreen</span>
            </button>
            <button type="button" className="soc-btn-refresh soc-sync" onClick={() => void loadAllData('manual')}
              aria-disabled={loading} aria-busy={manualSync} title={`Last synced: ${lastSync || 'Pending'}`}>
              <RefreshCw size={14} className={manualSync ? 'spin' : ''} />
              <span>Sync</span>
            </button>
          </div>
        </header>

        {cmdOpen && <Suspense fallback={<WorkspaceLoading />}><CommandPalette items={allNavItems} activeTab={activeTab}
          onClose={()=>setCmdOpen(false)} onNavigate={navigateToTab}
          onFullscreen={()=>setCommandCenterMode(p=>!p)} onSync={()=>void loadAllData('manual')}/></Suspense>}
        {(syncError || sessionNotice || (!lastSync && loading)) && <div className="workspace-notices">
          {syncError ? <div className="workspace-notice" role="status"><span>{lastSync?'Connection interrupted. Showing the last successful snapshot ('+lastSync+').':'Telemetry is unavailable. No snapshot has been loaded.'}</span><button type="button" className="viewer-button" disabled={loading} onClick={()=>void loadAllData()}>Retry connection</button></div> : !lastSync&&loading ? <div className="workspace-notice" role="status">Loading telemetry…</div>:null}
          {sessionNotice&&<div className="workspace-notice" role="status">{sessionNotice}<button className="viewer-button" type="button" onClick={closeSessionDetail}>Dismiss</button></div>}
        </div>}

        {/* Fullscreen Command Center Mode */}
        <AnimatePresence>
          {commandCenterMode && (
            <motion.div
              className="command-center-overlay blackgrid-bg"
              initial={prefersReduced ? false : { opacity: 0, scale: 0.995 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={prefersReduced ? undefined : { opacity: 0 }}
              transition={{ duration: prefersReduced ? 0 : 0.18 }}
            >
              <div className="fui-scanlines" />
              <div
                style={{
                  display: 'flex', flexWrap: 'wrap',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '6px 12px',
                  border: '1px solid rgba(0, 217, 255, 0.3)',
                  background: 'rgba(6, 13, 20, 0.94)',
                  flexShrink: 0,
                }}
              >
                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '10px' }}>
                  <HoneynetLogo size={26} animated={false} />
                  <span className="mono" style={{ fontSize: '13px', fontWeight: 800, color: '#fff', letterSpacing: '0.1em' }}>
                    Honeynet
                  </span>
                  <span className="soc-tag">
                    DB: {healthData?.database.status || '—'}
                  </span>
                  <span className="soc-tag">
                    RF: {healthData?.ml_model.status || '—'}
                  </span>
                </div>

                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '10px' }}>
                  <UtcClock />
                  <button
                    type="button"
                    onClick={() => void loadAllData('manual')}
                    aria-disabled={loading}
                    aria-busy={manualSync}
                    className="soc-btn-refresh soc-sync"
                  >
                    <RefreshCw size={12} className={manualSync ? 'spin' : ''} />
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
                <Suspense fallback={<WorkspaceLoading />}><BlackgridWorkspace
                  syncError={syncError} lastSync={lastSync}
                  overview={overview}
                  timeline={timeline}
                  distribution={distribution}
                  events={events}
                  sessions={sessions}
                  attackers={attackers}
                  alerts={alerts}
                  healthData={healthData}
                  sessionDetail={sessionDetail}
                  onSelectSession={handleSelectSession}
                  onCloseSessionDetail={closeSessionDetail}
                  isLivePaused={isLivePaused}
                  onToggleLivePause={() => setIsLivePaused((p) => !p)}
                /></Suspense>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Viewport Router */}
        <div inert={commandCenterMode} className={`soc-content ${activeTab === 'overview' ? 'blackgrid-viewport' : ''}`}>
          <AnimatePresence initial={false} mode="wait">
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
              {operator.role === 'admin' && activeTab === 'admin' && <Suspense fallback={<WorkspaceLoading />}><AdminWorkspace username={operator.username} /></Suspense>}

              {/* TAB 1: BLACKGRID 3-COLUMN INTELLIGENCE COMMAND CENTER */}
              {activeTab === 'overview' && (
                <Suspense fallback={<WorkspaceLoading />}><BlackgridWorkspace
                  syncError={syncError} lastSync={lastSync}
                  overview={overview}
                  timeline={timeline}
                  distribution={distribution}
                  events={events}
                  sessions={sessions}
                  attackers={attackers}
                  alerts={alerts}
                  healthData={healthData}
                  sessionDetail={sessionDetail}
                  onSelectSession={handleSelectSession}
                  onCloseSessionDetail={closeSessionDetail}
                  onNavigateTab={setActiveTab}
                  isLivePaused={isLivePaused}
                  onToggleLivePause={() => setIsLivePaused((p) => !p)}
                /></Suspense>
              )}

          {/* TAB 2: LIVE MONITORING */}
          {activeTab === 'live-events' && (
            <LiveEventsView
              events={events}
              loading={loading}
              lastSync={lastSync}
              syncError={syncError}
              isLivePaused={isLivePaused}
              onToggleLivePause={() => setIsLivePaused((p) => !p)}
              eventFilterType={eventFilterType}
              onChangeFilterType={setEventFilterType}
              eventSearchIp={eventSearchIp}
              onChangeSearchIp={setEventSearchIp}
              inspecting={!!inspection}
              onInspectSession={event => setInspection({ id: event.session_id, event })}
            />
          )}

          {/* TAB 3: THREAT DETECTION */}
          {activeTab === 'threat-detection' && (
            <SessionsTableView
              sessions={sessions}
              loading={loading}
              lastSync={lastSync}
              syncError={syncError}
              labelFilter={sessionLabelFilter}
              onChangeLabelFilter={setSessionLabelFilter}
              searchIp={sessionSearchIp}
              onChangeSearchIp={setSessionSearchIp}
              onSelectSession={id => setInspection({ id })}
            />
          )}

          {/* TAB 4: ATTACKER ANALYSIS */}
          {activeTab === 'attackers' && (
            <AttackersTableView
              attackers={attackers}
              loading={loading}
              lastSync={lastSync}
              syncError={syncError}
              canExport={operator.role === 'analyst' || operator.role === 'admin'}
              searchIp={attackerSearchIp}
              onChangeSearchIp={setAttackerSearchIp}
              onExportCsv={() => {
                void downloadExport('attackers', 'csv')
                  .then((result) => {
                    if (result.truncated) {
                      window.alert(`Export limited to ${result.rowCount ?? '1000'} rows. The file contains a subset of the records.`);
                    }
                  })
                  .catch((error) =>
                    window.alert(
                      error instanceof Error && error.message.includes('HTTP 413')
                        ? 'Export exceeds the size limit. Use the API with a smaller row limit.'
                        : 'Export failed. Check your connection and permissions.',
                    ),
                  );
              }}
              onDrillDownIp={(ip) => {
                setEventSearchIp(ip);
                navigateToTab('live-events');
              }}
            />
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
                        { label: 'Suspicious Tool Invocation', count: suspTools, color: '#FF3158' },
                        { label: 'Root Priv-Esc Attempt', count: rootAttempts, color: '#FF6B2C' },
                        { label: 'Reconnaissance Command', count: reconCmds, color: '#FFB020' },
                        { label: 'File Download Execution', count: downloads, color: '#00D9FF' },
                      ];

                      return flags.map((f) => (
                        <div key={f.label}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4, fontSize: '11.5px' }}>
                            <span style={{ color: 'var(--text-muted)' }}>{f.label}</span>
                            <span className="mono" style={{ fontWeight: 700, color: f.color }}>{f.count}</span>
                          </div>
                          <div style={{ height: 6, background: 'rgba(0, 217, 255, 0.08)', borderRadius: 2, overflow: 'hidden' }}>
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
                      <ScatterChart margin={chartMargin}>
                        <CartesianGrid stroke={chartPalette.grid} vertical={false} />
                        <XAxis type="number" dataKey="duration_sec" name="Duration" unit="s" {...chartAxisProps} />
                        <YAxis type="number" dataKey="login_attempts" name="Logins" {...chartAxisProps} allowDecimals={false} width={36} />
                        <ZAxis type="number" dataKey="commands_count" range={[40, 200]} />
                        <Tooltip
                          cursor={{ strokeDasharray: '3 3', stroke: 'rgba(148, 163, 184, 0.35)' }}
                          content={<ChartTooltip />}
                        />
                        <Scatter name="Sessions" data={sessions} fill={chartPalette.primaryBlue} isAnimationActive={false} />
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
          {activeTab === 'alerts' && operator && (
            <Suspense fallback={<WorkspaceLoading />}><AlertWorkspace key={operator.username} operator={operator} onChanged={() => void loadAllData()} onInspectSession={id => setInspection({ id })} /></Suspense>
          )}

          {/* TAB 7: ML PERFORMANCE */}
          {activeTab === 'ai-review' && <Intelligence sessions={sessions} detail={sessionDetail}
            notice={sessionNotice} onSelect={handleSelectSession} health={healthData}
            loaded={Boolean(lastSync)} failed={syncError} />}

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
                      <pre className="mono" style={{ fontSize: '11px', color: '#00D9FF', background: '#03070B', border: '1px solid rgba(0, 217, 255, 0.16)', padding: 12, borderRadius: 2 }}>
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
                    {mlData.classification_report && Object.keys(mlData.classification_report).length > 0 ? (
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
                  <div className="soc-panel" style={{padding:16}}>
                    <h2>Independent synthetic scenario check</h2>
                    <p className="soc-subtitle">Hand-authored scenario families, not independently verified real-world labels. Model scores are uncalibrated.</p>
                    {mlData.scenario_benchmark ? <div className="soc-table-wrapper"><table className="soc-table"><thead><tr><th>Method</th><th>Macro F1</th><th>Balanced accuracy</th></tr></thead><tbody><tr><td>Random Forest</td><td>{mlData.scenario_benchmark.model.macro_f1.toFixed(3)}</td><td>{mlData.scenario_benchmark.model.balanced_accuracy.toFixed(3)}</td></tr><tr><td>Fixed rule baseline</td><td>{mlData.scenario_benchmark.rule_baseline.macro_f1.toFixed(3)}</td><td>{mlData.scenario_benchmark.rule_baseline.balanced_accuracy.toFixed(3)}</td></tr></tbody></table><p>{mlData.scenario_benchmark.review_required} of {mlData.scenario_benchmark.samples} synthetic examples require review. This small stress set is not an accuracy estimate.</p></div> : <p>Retrain a signed V2 model to generate the scenario report.</p>}
                  </div>
                  <div className="soc-panel" style={{padding:16}}>
                    <h2>Feature distribution monitoring</h2>
                    <p className="soc-subtitle">Recent closed sessions compared with signed synthetic training distributions. Shift is not proof of model accuracy loss or malicious activity.</p>
                    {mlData.drift && <p>{mlData.drift.status.replaceAll('_',' ')} · {mlData.drift.samples} sessions</p>}
                    {!!mlData.drift?.features.length && <div className="soc-table-wrapper"><table className="soc-table"><thead><tr><th>Feature</th><th>Total variation distance</th><th>Review</th></tr></thead><tbody>{mlData.drift.features.map(f=><tr key={f.feature}><td>{f.feature}</td><td>{f.distance.toFixed(3)}</td><td>{f.shift?'Shift observed':'Below threshold'}</td></tr>)}</tbody></table></div>}
                  </div>
                </>
              ) : (
                <div className="soc-empty">
                  <div className="soc-empty-title">Model Metadata Unavailable</div>
                  <div className="soc-empty-sub">No verified model report is available. Check System Health or train a signed model.</div>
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
                      <div className="soc-kpi-bar" style={{ background: healthData.database.status === 'Available' ? '#00FF9C' : '#FF3158' }}></div>
                      <div className="soc-kpi-label">Database Store</div>
                      <div className="soc-kpi-val" style={{ fontSize: '15px', color: healthData.database.status === 'Available' ? '#00FF9C' : '#FF3158' }}>{healthData.database.status.toUpperCase()}</div>
                      <div className="soc-kpi-sub">SQLite storage</div>
                    </div>

                    <div className="soc-kpi-card">
                      <div className="soc-kpi-bar" style={{ background: healthData.hmac_key.status === 'Available' ? '#00FF9C' : '#FF3158' }}></div>
                      <div className="soc-kpi-label">Security Key</div>
                      <div className="soc-kpi-val" style={{ fontSize: '15px', color: healthData.hmac_key.status === 'Available' ? '#00FF9C' : '#FF3158' }}>{healthData.hmac_key.status.toUpperCase()}</div>
                      <div className="soc-kpi-sub">HMAC secret key status</div>
                    </div>

                    <div className="soc-kpi-card">
                      <div className="soc-kpi-bar" style={{ background: healthData.ml_model.status === 'Available' ? '#00FF9C' : '#FFB020' }}></div>
                      <div className="soc-kpi-label">Classifier Artifact</div>
                      <div className="soc-kpi-val" style={{ fontSize: '15px', color: healthData.ml_model.status === 'Available' ? '#00FF9C' : '#FFB020' }}>{healthData.ml_model.status.toUpperCase()}</div>
                      <div className="soc-kpi-sub">Random Forest model file</div>
                    </div>

                    <div className="soc-kpi-card">
                      <div className="soc-kpi-bar" style={{ background: healthData.ingestion.status === 'Available' ? '#00FF9C' : '#FFB020' }}></div>
                      <div className="soc-kpi-label">Log Ingestion Source</div>
                      <div className="soc-kpi-val" style={{ fontSize: '15px', color: healthData.ingestion.status === 'Available' ? '#00FF9C' : '#FFB020' }}>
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
                        <div>Log Source Status: <strong style={{ color: healthData.ingestion.status === 'Available' ? '#10b981' : '#f59e0b' }}>{healthData.ingestion.status}</strong></div>
                        <div>Watermark Offset: <span className="mono">{healthData.ingestion.watermark_offset ?? 'None'} bytes</span></div>
                        <SensorStatus health={healthData} />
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
        {inspection && <SessionInspector key={inspection.id} target={inspection} onClose={() => setInspection(null)} />}
      </main>
    </div>
  );
}

export default App;
