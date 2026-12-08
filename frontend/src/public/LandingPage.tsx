import { useEffect, useRef, useState, type ReactNode } from 'react';
import { siteConfig } from './siteConfig';
import { OptionalHeroVideo } from './OptionalHeroVideo';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUpRight,
  Check,
  ChevronRight,
  CircleDot,
  Fingerprint,
  GitBranch,
  Layers3,
  LockKeyhole,
  Menu,
  Network,
  Radio,
  ScanLine,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';

type SampleEvent = {
  id: string;
  time: string;
  type: string;
  source: string;
  level: string;
  color: string;
  title: string;
  detail: string;
  signal: string;
};

const sampleEvents: SampleEvent[] = [
  {
    id: 'evt-042',
    time: '14:32:08',
    type: 'CREDENTIAL ATTEMPT',
    source: 'edge-node-04',
    level: 'OBSERVED',
    color: 'mint',
    title: 'Repeated login pattern',
    detail: 'A synthetic sequence of repeated authentication attempts was observed at a decoy endpoint. This example is illustrative and does not represent live traffic.',
    signal: 'Pattern cluster · 03 related events',
  },
  {
    id: 'evt-038',
    time: '14:28:51',
    type: 'RECONNAISSANCE',
    source: 'sensor-lab-02',
    level: 'REVIEW',
    color: 'amber',
    title: 'Service discovery sequence',
    detail: 'A synthetic sequence of service checks suggests a reconnaissance workflow. The demo shows how events could be grouped for analyst review.',
    signal: 'Sequence match · synthetic sample',
  },
  {
    id: 'evt-031',
    time: '14:17:19',
    type: 'UNUSUAL BEHAVIOR',
    source: 'decoy-api-01',
    level: 'ANALYZE',
    color: 'blue',
    title: 'Unexpected request path',
    detail: 'A synthetic request path differs from the expected interaction pattern. An analyst can inspect the event context before drawing conclusions.',
    signal: 'Behavior deviation · needs context',
  },
];

const stages = [
  { number: '01', title: 'Observe', text: 'Decoy services create a controlled point of observation.', Icon: Radio },
  { number: '02', title: 'Collect', text: 'Activity becomes structured telemetry for review.', Icon: Layers3 },
  { number: '03', title: 'Understand', text: 'Related behaviors can be grouped into patterns.', Icon: Activity },
  { number: '04', title: 'Investigate', text: 'Analysts follow context, evidence, and uncertainty.', Icon: Search },
];

const sectionReveal = {
  hidden: { opacity: 1, y: 0 },
  visible: { opacity: 1, y: [4,0], transition:{duration:.3} },
};

function Wordmark() {
  return (
    <a className="wordmark" href="#top" aria-label="Honeynet home">
      <span className="brand-mark" aria-hidden="true"><i /><i /><i /><b /></span>
      <span>HONEYNET<span className="brand-period">.</span></span>
    </a>
  );
}

function Eyebrow({ children }: { children: ReactNode }) {
  return <div className="eyebrow"><span className="eyebrow-line" />{children}</div>;
}

function NetworkScene() {
  const reduced = useReducedMotion();
  const nodes = [
    [90, 138], [188, 72], [292, 125], [395, 68], [512, 118], [630, 76],
    [131, 270], [245, 224], [356, 280], [476, 220], [583, 292], [690, 230],
    [77, 398], [190, 354], [304, 430], [430, 375], [555, 435], [672, 373],
    [166, 530], [278, 500], [392, 560], [508, 520], [629, 560],
  ];
  const edges = [[0,1],[1,2],[2,3],[3,4],[4,5],[0,6],[1,7],[2,7],[2,8],[3,9],[4,9],[4,10],[5,11],[6,7],[7,8],[8,9],[9,10],[10,11],[6,12],[7,13],[8,14],[8,15],[9,15],[10,16],[11,17],[12,13],[13,14],[14,15],[15,16],[16,17],[13,18],[14,19],[14,20],[15,20],[16,21],[16,22],[18,19],[19,20],[20,21],[21,22]];
  const suspicious = new Set([7, 8, 15]);
  return (
    <div className="network-scene" aria-label="Abstract animated network visualization" role="img">
      <div className="scene-orbit orbit-one" />
      <div className="scene-orbit orbit-two" />
      <svg className="network-svg" viewBox="0 0 780 640" fill="none" aria-hidden="true">
        <defs>
          <radialGradient id="scene-glow"><stop stopColor="#43e7ad" stopOpacity=".28" /><stop offset="1" stopColor="#43e7ad" stopOpacity="0" /></radialGradient>
          <filter id="node-glow" x="-300%" y="-300%" width="700%" height="700%"><feGaussianBlur stdDeviation="5" result="blur" /><feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
          <linearGradient id="edge-grad"><stop stopColor="#6ff2c7" stopOpacity=".05" /><stop offset=".5" stopColor="#6ff2c7" stopOpacity=".55" /><stop offset="1" stopColor="#6ff2c7" stopOpacity=".08" /></linearGradient>
        </defs>
        <circle cx="386" cy="312" r="205" fill="url(#scene-glow)" />
        {edges.map(([a, b], i) => (
          <g key={`${a}-${b}`}>
            <path d={`M ${nodes[a][0]} ${nodes[a][1]} L ${nodes[b][0]} ${nodes[b][1]}`} stroke="#9ef6d5" strokeOpacity={i % 4 === 0 ? '.2' : '.095'} strokeWidth="1" />
            {!reduced && (i === 13 || i === 21 || i === 29) && <motion.path d={`M ${nodes[a][0]} ${nodes[a][1]} L ${nodes[b][0]} ${nodes[b][1]}`} stroke="url(#edge-grad)" strokeWidth="2" strokeDasharray="18 90" animate={{ strokeDashoffset: [108, 0] }} transition={{ duration: 3, repeat: 0, ease: 'linear', delay: 0 }} />}
          </g>
        ))}
        {nodes.map(([cx, cy], index) => (
          <g key={index} filter={suspicious.has(index) ? 'url(#node-glow)' : undefined}>
            <circle cx={cx} cy={cy} r={suspicious.has(index) ? 4 : 2.3} fill={suspicious.has(index) ? '#a0f9d7' : '#7ca99a'} fillOpacity={suspicious.has(index) ? '.95' : '.5'} />
            {suspicious.has(index) && <motion.circle cx={cx} cy={cy} r="10" stroke="#8df4ce" strokeOpacity=".5" strokeWidth="1" animate={reduced ? undefined : { r: [7, 15, 7], opacity: [0.5, 0, 0.5] }} transition={{ duration: 2.8, repeat: 0, delay: 0 }} />}
          </g>
        ))}
        <motion.path d="M 245 224 C 292 242 311 268 356 280 C 398 291 430 305 476 320" stroke="#b1f8dd" strokeWidth="1.4" strokeDasharray="4 8" opacity=".78" animate={reduced ? undefined : { strokeDashoffset: [0, -48], opacity: [0.18, 0.78, 0.18] }} transition={{ duration: 4.5, repeat: 0, ease: 'easeInOut' }} />
        <circle cx="476" cy="320" r="38" stroke="#79ecc1" strokeOpacity=".28" />
        <circle cx="476" cy="320" r="25" stroke="#79ecc1" strokeOpacity=".25" strokeDasharray="2 5" />
      </svg>
      <div className="scene-label label-top"><span className="tiny-pulse" /> SIGNAL OBSERVED <span className="label-muted">/ SYNTHETIC</span></div>
      <div className="scene-label label-left"><span>NODE 07</span><i /> BEHAVIORAL PATTERN</div>
      <div className="scene-label label-bottom">OBSERVATION FIELD <span>·</span> 01—04</div>
      <div className="scene-center-mark"><div className="center-core"><ScanLine size={24} strokeWidth={1.3} /></div><span>ANALYSIS<br />CONTEXT</span></div>
      <div className="scene-coordinate">HN / 04<br />38° 12' N</div>
    </div>
  );
}

function CapabilityArt({ kind }: { kind: 'honey' | 'behavior' | 'investigation' }) {
  return (
    <div className={`cap-art cap-art-${kind}`} aria-hidden="true">
      {kind === 'honey' && <><div className="honey-node"><Radio size={19} /></div><span className="cap-line line-a" /><span className="cap-line line-b" /><span className="cap-node node-a" /><span className="cap-node node-b" /><span className="cap-tag">DECOY SERVICE</span></>}
      {kind === 'behavior' && <><div className="behavior-rings"><i /><i /><i /><b /></div><span className="behavior-tag">PATTERN GROUP</span><span className="behavior-path" /></>}
      {kind === 'investigation' && <><div className="timeline"><i /><i /><i /><i /></div><div className="timeline-card"><span>EVENT CONTEXT</span><b /><b /><b /></div></>}
    </div>
  );
}

function PipelineVisual() {
  const reduced = useReducedMotion();
  return (
    <div className="pipeline-visual">
      <svg className="pipeline-connectors" viewBox="0 0 1000 100" preserveAspectRatio="none" aria-hidden="true">
        <path d="M 100 50 H 900" stroke="#19332e" strokeWidth="1" strokeDasharray="3 7" />
        {!reduced && <motion.path d="M 100 50 H 900" stroke="#77efc1" strokeWidth="1.5" strokeDasharray="36 900" animate={{ strokeDashoffset: [920, 0] }} transition={{ duration: 4, repeat: 0, ease: 'linear' }} />}
      </svg>
      {stages.map(({ number, title, text, Icon }, index) => (
        <motion.div key={number} className="pipeline-step" variants={sectionReveal}>
          <div className="pipeline-icon"><span className="step-number">{number}</span><Icon size={22} strokeWidth={1.4} /></div>
          <h3>{title}</h3><p>{text}</p>
          {index < stages.length - 1 && <ChevronRight className="mobile-step-arrow" size={17} />}
        </motion.div>
      ))}
    </div>
  );
}

export function LandingPage() {
  const [activeEvent, setActiveEvent] = useState(sampleEvents[0]);
  const [menuOpen, setMenuOpen] = useState(false);
  const [filter,setFilter]=useState('All events');
  const [reviewed,setReviewed]=useState<string[]>([]);
  const [shotFailed,setShotFailed]=useState(false);
  const menuButton=useRef<HTMLButtonElement>(null);
  const visibleEvents=sampleEvents.filter(e=>filter==='All events'||e.type===filter);
  useEffect(()=>{if(!menuOpen)return;document.querySelector<HTMLAnchorElement>('#main-navigation a')?.focus();const close=(e:KeyboardEvent)=>{if(e.key==='Escape'){setMenuOpen(false);menuButton.current?.focus();}};window.addEventListener('keydown',close);const mq=window.matchMedia('(min-width:721px)');const resize=()=>{if(mq.matches)setMenuOpen(false);};mq.addEventListener('change',resize);return()=>{window.removeEventListener('keydown',close);mq.removeEventListener('change',resize)};},[menuOpen]);
  const reduced = useReducedMotion();
  const revealTransition = reduced ? { duration: 0 } : undefined;


  return (
    <div id="top" className="public-redesign"><a href="#main" className="skip-link">Skip to content</a>
      <div className="site-backdrop" aria-hidden="true"><span className="backdrop-glow glow-a" /><span className="backdrop-glow glow-b" /></div>
      <header className="site-header">
        <div className="header-inner">
          <Wordmark />
          <nav id="main-navigation" className={`desktop-nav ${menuOpen ? 'nav-open' : ''}`} aria-label={menuOpen?"Mobile navigation":"Main navigation"}>
            <a href="#platform" onClick={() => setMenuOpen(false)}>Platform</a>
            <a href="#about" onClick={() => setMenuOpen(false)}>About</a>
            {siteConfig.signIn?<a className="mobile-signin" href={siteConfig.signIn}>Sign in <ArrowUpRight size={14} aria-hidden="true"/></a>:<span className="mobile-signin">Sign in · not configured</span>}
          </nav>
          {siteConfig.signIn?<a className="signin-link" href={siteConfig.signIn}>Sign in <ArrowUpRight size={14} aria-hidden="true"/></a>:<span className="signin-link">Sign in · not configured</span>}
          <button ref={menuButton} type="button" aria-controls="main-navigation" className="menu-toggle" aria-label={menuOpen ? 'Close menu' : 'Open menu'} aria-expanded={menuOpen} onClick={() => setMenuOpen(!menuOpen)}>{menuOpen ? <X /> : <Menu />}</button>
        </div>
      </header>
      <main id="main" tabIndex={-1}>
      <section className="hero section-shell" aria-labelledby="hero-title">
        <NetworkScene />
        <OptionalHeroVideo/>
        <div className="hero-copy">
          <motion.div initial={reduced?false:{opacity:1,y:8}} animate={{ opacity: 1, y: 0 }} transition={{ duration: reduced ? 0 : 0.65 }}>
            <Eyebrow>INTELLIGENT THREAT OBSERVATION</Eyebrow>
          </motion.div>
          <motion.h1 id="hero-title" initial={reduced?false:{opacity:1,y:10}} animate={{ opacity: 1, y: 0 }} transition={{ duration: reduced ? 0 : 0.8, delay: reduced ? 0 : 0.08 }}>
            Observe the threat.<br /><span>Understand the attack.</span>
          </motion.h1>
          <motion.p className="hero-description" initial={reduced?false:{opacity:1,y:8}} animate={{ opacity: 1, y: 0 }} transition={{ duration: reduced ? 0 : 0.7, delay: reduced ? 0 : 0.18 }}>
            Transform suspicious network activity into actionable security intelligence with intelligent honeypots and behavioral analytics.
          </motion.p>
          <motion.div className="hero-actions" initial={reduced?false:{opacity:1,y:8}} animate={{ opacity: 1, y: 0 }} transition={{ duration: reduced ? 0 : 0.65, delay: reduced ? 0 : 0.26 }}>
            <a className="button button-primary" href="#demo">Explore live demo <ArrowRight size={16} aria-hidden="true"/></a>
            <a className="button button-quiet" href="#platform">Discover platform <ArrowDown size={15} /></a>
          </motion.div>
          <div className="hero-footnote"><span className="footnote-mark"><ShieldCheck size={14} /></span><span>Illustrative product experience</span><i /> <span>No live telemetry</span></div>
        </div>
        <a className="scroll-cue" href="#platform" aria-label="Scroll to platform capabilities"><span>SCROLL TO EXPLORE</span><span className="scroll-cue-line" /></a>
      </section>

      <section className="signal-strip" aria-label="Product themes">
        <div className="signal-strip-inner">
          <span><span className="strip-dot" /> THREAT DETECTION</span>
          <span><span className="strip-dot" /> BEHAVIOR ANALYTICS</span>
          <span><span className="strip-dot" /> SECURE ARCHITECTURE</span>
          <span className="strip-note">OBSERVE · CONTEXTUALIZE · INVESTIGATE</span>
        </div>
      </section>

      <section tabIndex={-1} id="platform" className="platform-section section-shell section-space">
        <motion.div className="section-heading split-heading" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.3 }} transition={revealTransition}>
          <div><Eyebrow>THE PLATFORM</Eyebrow><h2>See the signal.<br /><span>Follow its story.</span></h2></div>
          <p>Honeynet is designed around a simple idea: suspicious activity becomes more useful when it can be observed, connected, and investigated with context.</p>
        </motion.div>
        <div className="capability-grid">
          <motion.article className="capability-card" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.25 }}>
            <CapabilityArt kind="honey" /><div className="card-index">01 / OBSERVE</div><h3>Intelligent honeypots</h3><p>Controlled decoy services create a place to observe suspicious interactions without confusing them for ordinary production traffic.</p><a href="#how-it-works" aria-label="Learn how observation works" className="card-link"><ArrowUpRight size={17} /></a>
          </motion.article>
          <motion.article className="capability-card" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.25 }} transition={{ delay: reduced ? 0 : 0.1 }}>
            <CapabilityArt kind="behavior" /><div className="card-index">02 / CONNECT</div><h3>Behavioral analysis</h3><p>Bring related events into view so teams can examine patterns, ask better questions, and keep context close to the evidence.</p><a href="#demo" aria-label="Explore the synthetic demo" className="card-link"><ArrowUpRight size={17} /></a>
          </motion.article>
          <motion.article className="capability-card" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.25 }} transition={{ delay: reduced ? 0 : 0.2 }}>
            <CapabilityArt kind="investigation" /><div className="card-index">03 / UNDERSTAND</div><h3>Focused investigations</h3><p>Move from an individual observation toward a clearer picture, while keeping analyst judgment and uncertainty in the loop.</p><a href="#blackgrid" aria-label="See the BLACKGRID showcase" className="card-link"><ArrowUpRight size={17} /></a>
          </motion.article>
        </div>
      </section>

      <section className="threat-section section-space">
        <div className="threat-inner section-shell">
          <motion.div className="threat-copy" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.25 }}>
            <Eyebrow>THE THREAT LANDSCAPE</Eyebrow><h2>Every attempt<br />leaves <span>a trace.</span></h2><p>Credential attempts. Reconnaissance. Unexpected behavior. Honeynet’s observation model puts activity into context so it can be examined rather than simply counted.</p><div className="illustrative-note"><CircleDot size={14} /> Illustrative examples · not live threat data</div>
          </motion.div>
          <motion.div className="threat-map" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.2 }}>
            <div className="map-topline"><span>OBSERVATION MAP</span><span className="map-sim-tag">SYNTHETIC VIEW</span></div>
            <div className="map-canvas">
              <div className="map-grid" />
              <svg viewBox="0 0 660 340" preserveAspectRatio="none" aria-hidden="true">
                <path className="trace trace-mint" d="M 38 260 C 118 249 122 171 211 174 S 312 236 393 175 S 521 191 622 77" />
                <path className="trace trace-amber" d="M 34 82 C 142 97 182 63 250 132 S 345 266 432 246 S 540 125 624 143" />
                <path className="trace trace-blue" d="M 34 303 C 150 298 190 216 254 217 S 370 112 438 116 S 546 289 630 280" />
              </svg>
              <div className="map-point point-a"><i /><span>CREDENTIAL<br />ATTEMPTS</span></div>
              <div className="map-point point-b"><i /><span>RECONNAISSANCE</span></div>
              <div className="map-point point-c"><i /><span>UNUSUAL<br />BEHAVIOR</span></div>
              <div className="map-hub"><span className="hub-ring" /><Network size={20} /><small>OBSERVE</small></div>
              <div className="map-coordinate coord-a">HN / 07</div><div className="map-coordinate coord-b">SIGNAL RELATIONSHIPS — CONCEPTUAL</div>
            </div>
            <div className="map-legend"><span><i className="legend-mint" /> AUTH PATTERN</span><span><i className="legend-amber" /> RECON</span><span><i className="legend-blue" /> BEHAVIOR</span></div>
          </motion.div>
        </div>
      </section>

      <section id="how-it-works" className="pipeline-section section-shell section-space">
        <motion.div className="section-heading centered-heading" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.3 }}>
          <Eyebrow>FROM SIGNAL TO CONTEXT</Eyebrow><h2>Make the path <span>visible.</span></h2><p>A simple view of how an observation can become an investigation.</p>
        </motion.div>
        <motion.div className="pipeline-wrap" initial={false} whileInView="visible" variants={{ hidden: {}, visible: { transition: { staggerChildren: reduced ? 0 : 0.12 } } }} viewport={{ once: true, amount: 0.2 }}>
          <PipelineVisual />
        </motion.div>
        <div className="pipeline-caption"><span className="caption-dot" /> CONCEPTUAL WORKFLOW <span className="caption-divider" /> Conceptual workflow based on Honeynet’s observation and investigation architecture.</div>
      </section>

      <section tabIndex={-1} id="demo" className="demo-section section-space">
        <div className="demo-shell section-shell">
          <motion.div className="section-heading split-heading demo-heading" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.25 }}>
            <div><Eyebrow>SAFE TO EXPLORE</Eyebrow><h2>Curiosity, without<br /><span>the risk.</span></h2></div>
            <p>Explore a frontend-only simulation. Select a sample event to see how observation details might be brought together for review.</p>
          </motion.div>
          <div className="simulator">
            <div className="sim-topbar"><div className="sim-product"><span className="sim-product-mark"><ScanLine size={15} /></span><span>HONEYNET <b>/</b> OBSERVATION VIEW</span></div><div className="sim-status"><span className="status-lamp" /> SYNTHETIC DEMONSTRATION</div></div>
            <div className="demo-controls"><label htmlFor="event-filter">Filter example events</label><select id="event-filter" value={filter} onChange={e=>{const value=e.target.value;setFilter(value);setActiveEvent(sampleEvents.find(event=>value==="All events"||event.type===value)??sampleEvents[0]);}}><option>All events</option>{sampleEvents.map(e=><option key={e.id} value={e.type}>{e.type==="RECONNAISSANCE"?"Reconnaissance":e.type==="CREDENTIAL ATTEMPT"?"Credential attempts":"Unusual behavior"}</option>)}</select><span role="status">{reviewed.length} of {sampleEvents.length} examples reviewed</span><button className="button button-quiet" type="button" onClick={()=>{setReviewed([]);setFilter("All events");setActiveEvent(sampleEvents[0]);}}>Reset demo</button></div><div className="sim-body">
              <div className="event-column">
                <div className="sim-column-head"><span>OBSERVED EVENTS</span><span>{visibleEvents.length} SAMPLES</span></div>
                <div className="event-list" role="group" aria-label="Synthetic sample events">
                  {visibleEvents.map((event) => (
                    <button key={event.id} className={`event-row ${activeEvent.id === event.id ? 'event-active' : ''}`} onClick={() => setActiveEvent(event)} type="button" aria-pressed={activeEvent.id === event.id}>
                      <span className={`event-icon event-${event.color}`}><Activity size={16} /></span><span className="event-main"><span className="event-kind">{event.type}</span><strong>{event.title}</strong><small>{event.time} <i>/</i> {event.source}{reviewed.includes(event.id)?" · Reviewed":""}</small></span><ChevronRight className="event-chevron" size={15} />
                    </button>
                  ))}
                </div>
                <div className="sim-sidebar-note"><Fingerprint size={15} /><span>Sample activity is generated locally in this page. It is not live monitoring.</span></div>
              </div>
              <div className="event-detail" aria-label="Selected synthetic event">
                <div className="detail-label-row"><span>EVENT DETAIL</span><span className={`detail-level level-${activeEvent.color}`}>{activeEvent.level}</span></div>
                <AnimatePresence mode="wait">
                  <motion.div key={activeEvent.id} initial={reduced?false:{opacity:.9,y:5}} animate={{ opacity: 1, y: 0 }} exit={reduced?undefined:{opacity:.9,y:-3}} transition={{ duration: reduced ? 0 : 0.25 }} className="detail-content">
                    <div aria-live="polite" className="detail-id">{activeEvent.id} <span>·</span> {activeEvent.time}</div><h3>{activeEvent.title}</h3><p>{activeEvent.detail}</p>
                    <div className="detail-signal"><div className="signal-wave"><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /><i /></div><span>{activeEvent.signal}</span></div>
                    <div className="detail-meta"><div><small>OBSERVATION POINT</small><b>{activeEvent.source}</b></div><div><small>DATA SOURCE</small><b>Local demo sample</b></div><div><small>CONFIDENCE</small><b>Analyst review required</b></div></div>
                  </motion.div>
                </AnimatePresence>
                <button type="button" className="button button-primary review-action" disabled={reviewed.includes(activeEvent.id)} onClick={()=>setReviewed(previous=>previous.includes(activeEvent.id)?previous:[...previous,activeEvent.id])}>{reviewed.includes(activeEvent.id)?"Reviewed":"Mark reviewed"} <Check size={16} aria-hidden="true"/></button>
              </div>
            </div>
            <div className="sim-footbar"><span><span className="sim-lock"><LockKeyhole size={12} /></span> Isolated from the SOC environment</span><span>NO BACKEND CONNECTION <i>·</i> NO PRODUCTION DATA</span></div>
          </div>
        </div>
      </section>

      <section id="blackgrid" className="blackgrid-section section-shell section-space">
        <div className="blackgrid-layout">
          <motion.div className="blackgrid-copy" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.3 }}>
            <Eyebrow>THE OPERATIONS WORKSPACE</Eyebrow><h2>Meet <span>BLACKGRID.</span></h2><p>Honeynet introduces the platform. BLACKGRID remains the security operations workspace where the real operational experience belongs.</p>{siteConfig.walkthrough?<a className="text-action" href={siteConfig.walkthrough}>Product walkthrough <ArrowUpRight size={16}/></a>:siteConfig.signIn?<a className="text-action" href={siteConfig.signIn}>Open protected workspace <ArrowUpRight size={16}/></a>:<span className="text-action">Walkthrough URL not configured</span>}{(!siteConfig.screenshot||shotFailed)&&<div className="blackgrid-disclaimer"><span className="disclaimer-marker">!</span><span>Approved BLACKGRID screenshot required. The illustration is not a deployed dashboard.</span></div>}
          </motion.div>
          <motion.div className="product-frame-wrap" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.2 }}>
            <div className="product-frame-glow" />
            <div className="product-frame">
              <div className="frame-chrome"><div className="chrome-dots"><i /><i /><i /></div><span>BLACKGRID / PRODUCT SHOWCASE</span><span className="frame-zoom"><ArrowUpRight size={14} /></span></div>
              {siteConfig.screenshot&&!shotFailed?<img className="approved-dashboard-shot" src={siteConfig.screenshot} alt="Approved BLACKGRID product screenshot" width="1200" height="675" loading="lazy" onError={()=>setShotFailed(true)}/>:<div className="screenshot-placeholder">
                <div className="placeholder-grid" />
                <div className="placeholder-icon"><ScanLine size={27} /></div>
                <strong>ADD APPROVED BLACKGRID SCREENSHOT</strong>
                <span>Replace this clearly marked visual placeholder<br />with a real product capture.</span>
                <div className="placeholder-corner corner-tl" /><div className="placeholder-corner corner-tr" /><div className="placeholder-corner corner-bl" /><div className="placeholder-corner corner-br" />
              </div>}
              <div className="frame-caption"><span>BLACKGRID</span><span>OPERATIONAL WORKSPACE <i>·</i> {siteConfig.screenshot&&!shotFailed?"APPROVED SCREENSHOT":"SCREENSHOT NEEDED"}</span></div>
            </div>
          </motion.div>
        </div>
      </section>

      <section tabIndex={-1} id="about" className="principles-section section-space">
        <div className="principles-inner section-shell">
          <motion.div className="principles-heading" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.3 }}>
            <Eyebrow>BUILT WITH INTENT</Eyebrow><h2>Security is a<br /><span>practice.</span></h2><p>Good security design is specific, testable, and transparent about what is and is not verified.</p>
          </motion.div>
          <motion.div className="principles-list" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.2 }}>
            <div className="principle-row"><span className="principle-icon"><LockKeyhole size={17} /></span><div><h3>Identity and browser security</h3><p>The V3 development branch includes privileged-account MFA, encrypted TOTP secrets, role-based access, HttpOnly sessions, CSRF protection and Content Security Policy. Production deployment still needs acceptance checks.</p></div><span className="verify-label verified-label">V3</span></div>
            <div className="principle-row"><span className="principle-icon"><Layers3 size={17}/></span><div><h3>Separate identity and telemetry</h3><p>Configured runtime databases are separated and model artifacts are signature-verified before loading. Live sensor containment requires lab verification.</p></div><span className="verify-label">LAB CHECK</span></div><div className="principle-row"><span className="principle-icon"><Network size={17} /></span><div><h3>Keep the demo isolated</h3><p>This landing-page demonstration uses local synthetic examples and has no operational backend connection.</p></div><span className="verify-label verified-label"><Check size={13} /> IN DEMO</span></div>
            <div className="principle-row"><span className="principle-icon"><Activity size={17} /></span><div><h3>Make uncertainty visible</h3><p>Machine-assisted analysis can help surface relationships. It is not a substitute for investigation or analyst judgment.</p></div><span className="verify-label">LIMITS</span></div>
          </motion.div>
        </div>
      </section>

      <section id="open-source" className="research-section section-shell section-space">
        <motion.div className="research-card" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.25 }}>
          <div className="research-orbit" aria-hidden="true"><span /><span /><span /><i /></div>
          <div className="research-copy"><Eyebrow>RESEARCH & TECHNOLOGY</Eyebrow><h2>Show the method.<br /><span>Respect the limits.</span></h2><p>Controlled honeypot observations become structured session features. Explicit detection rules and experimental Random Forest classification support review. Signed reports compare a synthetic holdout and hand-authored scenarios with a fixed rule baseline. Distribution checks flag feature shifts; scores remain uncalibrated. Independent real-world evaluation is outstanding.</p><div className="research-tags"><span>ARCHITECTURE</span><span>METHODOLOGY</span><span>LIMITATIONS</span></div></div>
          <div className="research-link"><a className="repo-placeholder" href={siteConfig.repository}><GitBranch size={18} aria-hidden="true"/><div><strong>ENGINEERING REPOSITORY</strong><span>Honeynet on GitHub</span></div><ArrowUpRight size={16} aria-hidden="true"/></a><p>Review the source, architecture and development history. Repository visibility and licensing should be reviewed before publication.</p></div>
        </motion.div>
      </section>

      <section className="closing-section section-shell">
        <div className="closing-rule" />
        <motion.div className="closing-content" variants={sectionReveal} initial={false} whileInView="visible" viewport={{ once: true, amount: 0.3 }}>
          <div><Eyebrow>OBSERVE WITH INTENTION</Eyebrow><h2>Make the unknown<br /><span>more understandable.</span></h2></div>
          <a className="button button-primary closing-button" href="#demo">Explore Honeynet <ArrowRight size={16} /></a>
        </motion.div>
        <div className="closing-mark"><span>HN</span><i /></div>
      </section>

      </main>
      <footer className="site-footer section-shell">
        <div className="footer-main"><Wordmark /><p>Observe the threat.<br />Understand the attack.<br />{siteConfig.signIn?<a href={siteConfig.signIn}>Sign in to BLACKGRID</a>:<span>Sign-in URL not configured.</span>}</p></div>
        <div className="footer-links"><a href="#platform">Platform</a><a href="#about">About</a><a href="#blackgrid">BLACKGRID</a><a href="#open-source">Engineering</a></div>
        <div className="footer-bottom"><span>© HONEYNET · PRODUCT DEMO</span><span>ALL EXAMPLE ACTIVITY IS SYNTHETIC <i>·</i> NOT LIVE MONITORING</span><a href="#top" className="back-top">BACK TO TOP <ArrowUpRight size={13} /></a></div>
      </footer>
    </div>
  );
}
