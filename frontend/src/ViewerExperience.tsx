import { useEffect, useRef, useState } from 'react';
import { Activity, ArrowRight, ArrowLeft, Bell, BrainCircuit, Eye, Hexagon, Laptop, Maximize2, Minimize2, Pause, Play, Radar, RotateCcw, ShieldAlert } from 'lucide-react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import type { OverviewData } from './types';
import './ViewerExperience.css';

const stages = [
  { title: 'A connection arrives', short: 'Connect', icon: Laptop, detail: 'A device connects to a decoy server that is designed to attract and observe suspicious activity.', note: 'A connection alone does not prove malicious intent.' },
  { title: 'Honeynet records behavior', short: 'Capture', icon: Hexagon, detail: 'The honeypot collects activity such as login attempts and commands. Honeynet groups related records into sessions.', note: 'A session is a sequence of related interactions.' },
  { title: 'Machine learning examines patterns', short: 'Analyze', icon: BrainCircuit, detail: 'A Random Forest model examines recorded behavior and estimates whether the session is benign, suspicious or malicious.', note: 'A model classification is an estimate, not proof of an attack.' },
  { title: 'An alert helps an analyst investigate', short: 'Investigate', icon: ShieldAlert, detail: 'When detection conditions are met, Honeynet generates an alert so an analyst can investigate the underlying activity.', note: 'Honeynet observes and reports; it does not automatically block attacks.' },
] as const;

const sceneNodes = [
  { x: 100, label: 'Device', caption: 'Connection' },
  { x: 300, label: 'Decoy server', caption: 'Recorded activity' },
  { x: 500, label: 'ML model', caption: 'Behavior patterns' },
  { x: 700, label: 'Analyst', caption: 'Investigation' },
] as const;

const sceneMessages = [
  ['Connection request', 'The decoy receives a connection.'],
  ['Activity recorded', 'Related activity is grouped into a session.'],
  ['Behavior evaluated', 'The model estimates a risk category.'],
  ['Review potential threat', 'An alert may be generated when rules match.'],
] as const;

function ThreatJourney({ stage, animate }: { stage: number; animate: boolean }) {
  const active = sceneNodes[stage];
  const startX = stage === 0 ? 20 : sceneNodes[stage - 1].x;
  return (
    <div className="viewer-journey">
      <div className="viewer-journey-top"><span>THREAT JOURNEY</span><span>ILLUSTRATIVE EXAMPLE</span></div>
      <svg viewBox="0 0 800 290" role="img" aria-label={sceneMessages[stage].join('. ')}>
        <defs>
          <pattern id="journey-grid" width="20" height="20" patternUnits="userSpaceOnUse"><path d="M20 0H0V20" stroke="#20404b" strokeWidth=".6" fill="none" /></pattern>
          <radialGradient id="journey-aura"><stop stopColor="#00d9ff" stopOpacity=".2" /><stop offset="1" stopColor="#00d9ff" stopOpacity="0" /></radialGradient>
        </defs>
        <rect width="800" height="290" fill="url(#journey-grid)" opacity=".55" />
        <motion.circle cx={active.x} cy="118" r="100" fill="url(#journey-aura)" initial={false} animate={{ cx: active.x }} transition={{ duration: animate ? .65 : 0, ease: 'easeInOut' }} />
        <path d="M20 118H700" stroke="#284e5c" strokeWidth="2" strokeDasharray="5 7" />
        <motion.path d={'M20 118H' + active.x} stroke="#00d9ff" strokeWidth="2.5" fill="none" key={'path-' + stage} initial={animate ? { pathLength: 0 } : false} animate={{ pathLength: 1 }} transition={{ duration: animate ? .8 : 0 }} />
        {sceneNodes.map((node, index) => (
          <g key={node.label} className={index === stage ? 'journey-node active' : 'journey-node'}>
            <circle cx={node.x} cy="118" r="53" fill="#091923" stroke={index <= stage ? '#327a8d' : '#284653'} strokeDasharray="3 6" />
            {index === stage && <motion.circle key={stage} cx={node.x} cy="118" r="45" fill="none" stroke="#00d9ff" initial={animate ? { r: 42, opacity: .9 } : false} animate={animate ? { r: 66, opacity: 0 } : { r: 49, opacity: .6 }} transition={{ duration: animate ? 1.4 : 0, repeat: animate ? 1 : 0 }} />}
            <rect x={node.x - 33} y="85" width="66" height="66" rx="12" fill={index === stage ? '#103c49' : '#0a202b'} stroke={index === stage ? '#00d9ff' : '#345460'} strokeWidth={index === stage ? 2 : 1} />
            <g transform={'translate(' + (node.x - 18) + ' 100)'} stroke={index <= stage ? '#7ceaff' : '#9bb4c1'} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" fill="none">
              {index === 0 && <><rect x="3" y="3" width="30" height="23" rx="3" /><path d="M0 32H36M13 26V32M23 26V32" /></>}
              {index === 1 && <><path d="M18 1 34 10V26L18 35 2 26V10Z" /><path d="M18 10 25 14V22L18 26 11 22V14Z" /></>}
              {index === 2 && <><rect x="7" y="7" width="22" height="22" rx="4" /><path d="M12 1V7M24 1V7M12 29V35M24 29V35M1 12H7M1 24H7M29 12H35M29 24H35M13 18H23M18 13V23" /></>}
              {index === 3 && <><path d="M18 2 32 7V18C32 25 26 31 18 34 10 31 4 25 4 18V7Z" /><path d="M18 10V19M18 25H18.1" /></>}
            </g>
            <text x={node.x} y="190" textAnchor="middle" fontSize="16" fontWeight="700" fill={index === stage ? '#e9fcff' : '#a8c1ce'}>{node.label}</text>
            <text x={node.x} y="210" textAnchor="middle" fontSize="12" fill="#a0bbc8">{node.caption}</text>
          </g>
        ))}
        {animate && <motion.circle key={'packet-' + stage} cy="118" r="4" fill="#b8faff" initial={{ cx: startX, opacity: 0 }} animate={{ cx: active.x - 36, opacity: [0, 1, 1, 0] }} transition={{ duration: 1.25, ease: 'easeInOut' }} />}
        <text x="400" y="254" textAnchor="middle" fill="#6ee7f5" fontSize="17" fontWeight="700">{sceneMessages[stage][0]}</text>
        <text x="400" y="275" textAnchor="middle" fill="#b3c9d6" fontSize="13">{sceneMessages[stage][1]}</text>
      </svg>
      <div className="viewer-journey-caption">Conceptual visualization of the detection process. Moving markers are not live network packets.</div>
    </div>
  );
}

interface ViewerProps {
  overview: OverviewData | null;
  lastSync: string;
  paused: boolean;
  onOpenAnalyst: () => void;
}

export function ViewerExperience({ overview, lastSync, paused, onOpenAnalyst }: ViewerProps) {
  const reduced = useReducedMotion();
  const rootRef = useRef<HTMLElement>(null);
  const [stage, setStage] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [motionEnabled, setMotionEnabled] = useState(true);
  const animate = motionEnabled && !reduced;
  const [fullscreen, setFullscreen] = useState(false);
  const [fullscreenError, setFullscreenError] = useState('');
  const current = stages[stage];
  const StageIcon = current.icon;

  useEffect(() => {
    if (!playing || !animate) return;
    const timer = window.setTimeout(() => {
      if (stage === stages.length - 1) setPlaying(false);
      else setStage(stage + 1);
    }, 5000);
    return () => window.clearTimeout(timer);
  }, [playing, stage, animate]);

  useEffect(() => {
    const onVisibility = () => { if (document.hidden) setPlaying(false); };
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, []);

  useEffect(() => {
    const sync = () => setFullscreen(document.fullscreenElement === rootRef.current);
    document.addEventListener('fullscreenchange', sync);
    return () => document.removeEventListener('fullscreenchange', sync);
  }, []);

  const chooseStage = (index: number) => {
    setPlaying(false);
    setStage(index);
  };

  const togglePresentation = async () => {
    setFullscreenError('');
    try {
      if (document.fullscreenElement === rootRef.current) await document.exitFullscreen();
      else if (rootRef.current?.requestFullscreen) await rootRef.current.requestFullscreen();
      else setFullscreenError('Fullscreen is not supported in this browser. You can still present this page.');
    } catch {
      setFullscreenError('Fullscreen could not be opened. You can still present this page.');
    }
  };

  const openAnalyst = async () => {
    if (document.fullscreenElement === rootRef.current) {
      try { await document.exitFullscreen(); } catch { /* The workspace remains accessible. */ }
    }
    onOpenAnalyst();
  };

  const metrics = [
    { label: 'Recorded activities', value: overview?.metrics.total_events, icon: Activity, explanation: 'Individual events collected from the decoy.' },
    { label: 'Observed sessions', value: overview?.metrics.total_sessions, icon: Radar, explanation: 'Related interactions grouped together.' },
    { label: 'Flagged sessions', value: overview ? overview.metrics.malicious_sessions + overview.metrics.suspicious_sessions : undefined, icon: Eye, explanation: 'Sessions classified as suspicious or malicious.' },
    { label: 'Security alerts', value: overview?.metrics.total_alerts, icon: Bell, explanation: 'Alerts generated by the detection system.' },
  ];

  return (
    <section ref={rootRef} className={'viewer-experience' + (animate ? '' : ' motion-paused')} aria-label="Honeynet project overview">
      <div className="viewer-hero">
        <div className="viewer-hero-copy">
          <div className="viewer-eyebrow"><Hexagon size={15} /> HONEYNET / PROJECT OVERVIEW</div>
          <h1>See how cyber threats <span>are discovered.</span></h1>
          <p>Honeynet uses decoy servers to observe suspicious behavior, analyzes the recorded activity with machine learning, and helps security analysts investigate threats.</p>
          <div className="viewer-actions">
            <button type="button" className="viewer-button primary" onClick={() => void openAnalyst()}>Technical workspace <ArrowRight size={16} /></button>
            <button type="button" className="viewer-button" onClick={() => void togglePresentation()}>{fullscreen ? <Minimize2 size={16} /> : <Maximize2 size={16} />}{fullscreen ? 'Exit presentation' : 'Presentation mode'}</button>
          </div>
          {fullscreenError && <p role="status" className="viewer-hint">{fullscreenError}</p>}
          {!reduced && <button type="button" className="viewer-button viewer-motion-control" aria-pressed={!motionEnabled} onClick={() => { setMotionEnabled(!motionEnabled); setPlaying(false); }}>{motionEnabled ? 'Pause visual effects' : 'Resume visual effects'}</button>}
        </div>
        <div className="viewer-emblem" aria-hidden="true">
          <svg viewBox="0 0 240 240" fill="none">
            <circle cx="120" cy="120" r="104" stroke="currentColor" opacity=".13" />
            <circle className="viewer-orbit" cx="120" cy="120" r="96" stroke="currentColor" strokeDasharray="24 14 3 14" opacity=".55" />
            <circle className="viewer-orbit reverse" cx="120" cy="120" r="76" stroke="currentColor" strokeDasharray="6 9" opacity=".32" />
            <path d="M120 61 171 91 171 149 120 179 69 149 69 91Z" fill="#092b35" stroke="currentColor" strokeWidth="1.5" />
            <path d="M120 77 158 99 158 141 120 163 82 141 82 99Z" stroke="currentColor" opacity=".4" />
            <path d="M105 102V138M135 102V138M105 120H135" stroke="currentColor" strokeWidth="5" strokeLinecap="round" />
            <circle cx="120" cy="24" r="3" fill="currentColor" />
            <circle cx="216" cy="120" r="3" fill="currentColor" />
          </svg>
        </div>
      </div>

      <div className="viewer-section-heading"><h2>What has Honeynet observed?</h2><span className="viewer-hint">{paused ? 'Updates paused · ' : ''}{lastSync ? 'Last successful sync: ' + lastSync : 'Waiting for telemetry'}</span></div>
      <div className="viewer-metrics">
        {metrics.map(({ label, value, icon: Icon, explanation }) => (
          <article className="viewer-metric" key={label}>
            <Icon size={19} aria-hidden="true" />
            <strong>{value === undefined ? '—' : value.toLocaleString()}</strong>
            <h3>{label}</h3>
            <p>{explanation}</p>
          </article>
        ))}
      </div>

      <div className="viewer-story">
        <div className="viewer-section-heading">
          <div><div className="viewer-eyebrow">INTERACTIVE WALKTHROUGH / ILLUSTRATIVE</div><h2>From connection to investigation</h2></div>
          <span className="viewer-hint">Step {stage + 1} of {stages.length}</span>
        </div>
        <p className="viewer-hint">A guided example of how the system works, not a replay of a real attack.</p>
        <ThreatJourney stage={stage} animate={animate} />
        <div className="viewer-flow" aria-label="Walkthrough stages">
          {stages.map(({ short, icon: Icon }, index) => (
            <button type="button" key={short} className={'viewer-stage' + (index === stage ? ' current' : '') + (index < stage ? ' visited' : '')} aria-current={index === stage ? 'step' : undefined} onClick={() => chooseStage(index)}>
              <span className="viewer-stage-icon"><Icon size={25} aria-hidden="true" /></span>
              <span className="viewer-stage-label">{index + 1}. {short}</span>
            </button>
          ))}
        </div>
        <AnimatePresence mode="wait" initial={false}>
          <motion.div key={stage} className="viewer-story-detail" initial={!animate ? false : { opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={!animate ? undefined : { opacity: 0, y: -6 }} transition={{ duration: animate ? 0.25 : 0 }} aria-live="polite">
            <span className="viewer-detail-icon"><StageIcon size={32} aria-hidden="true" /></span>
            <div><h3>{current.title}</h3><p>{current.detail}</p><p className="viewer-note">{current.note}</p></div>
          </motion.div>
        </AnimatePresence>
        <div className="viewer-controls">
          <button type="button" className="viewer-button" disabled={stage === 0} onClick={() => chooseStage(stage - 1)}><ArrowLeft size={15} /> Previous</button>
          {animate && <button type="button" className="viewer-button" aria-pressed={playing} onClick={() => { if (!playing && stage === stages.length - 1) setStage(0); setPlaying(!playing); }}>{playing ? <Pause size={15} /> : <Play size={15} />}{playing ? 'Pause tour' : 'Play tour'}</button>}
          <button type="button" className="viewer-button primary" onClick={() => chooseStage(stage === stages.length - 1 ? 0 : stage + 1)}>{stage === stages.length - 1 ? 'Replay' : 'Next step'}{stage === stages.length - 1 ? <RotateCcw size={15} /> : <ArrowRight size={15} />}</button>
        </div>
      </div>
      <p className="viewer-footer">Honeynet is a monitoring and deception research system. Alerts and model classifications require interpretation. This presentation does not change access permissions.</p>
    </section>
  );
}
