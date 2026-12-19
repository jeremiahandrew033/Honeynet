import { useEffect, useRef, useState, type ReactNode } from 'react';
import { siteConfig } from './siteConfig';
import { OptionalHeroVideo } from './OptionalHeroVideo';
import { NetworkScene } from './NetworkScene';
import { CapabilityArt, PipelineVisual } from './StoryVisuals';
import { ObservationSimulator } from './ObservationSimulator';
import { BlackgridShowcase } from './BlackgridShowcase';
import { navigation, useSiteMicroInteractions, type Section } from './SiteMicroInteractions';
import { motion, useReducedMotion } from 'motion/react';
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
  LockKeyhole,
  Menu,
  ScanLine,
  ShieldCheck,
  X,
} from 'lucide-react';

import { sampleEvents, sampleSession, type SampleEvent } from './sampleSession';

const features = [
  { kind: 'honey', label: 'Observe', title: 'Decoy servers', copy: 'An SSH or Telnet honeypot looks like a server. It records how visitors sign in and what they type.', action: 'Inspect the login' },
  { kind: 'behavior', label: 'Connect', title: 'Session timelines', copy: 'Honeynet puts commands in order so you can see what happened after a successful login.', action: 'Follow the commands' },
  { kind: 'investigation', label: 'Investigate', title: 'Analyst review', copy: 'Check the timing and sequence of events before deciding whether a visit needs a closer look.', action: 'Review the exit' },
] as const;

const sectionReveal = {
  hidden: { opacity: 1, y: 0 },
  visible: { opacity: [.9,1], y: [9,0], transition:{duration:.5,ease:'easeOut' as const} },
};

function Wordmark() {
  return (
    <a className="wordmark" href="#top" aria-label="Honeynet home">
      <img className="brand-mark" src="/favicon.svg?v=hn3" alt="" width={32} height={32}/>
      <span>HONEYNET<span className="brand-period">.</span></span>
    </a>
  );
}

function Eyebrow({ children }: { children: ReactNode }) {
  return <div className="eyebrow"><span className="eyebrow-line" />{children}</div>;
}

function SiteHeader({ activeSection }: { activeSection: Section }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!menuOpen) return;
    menu.current?.querySelector('a')?.focus({ preventScroll: true });

    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setMenuOpen(false);
        menuButton.current?.focus({ preventScroll: true });
      }
    }

    function dismissOutside({ target }: Event) {
      if (target instanceof Node && !menu.current?.contains(target) && !menuButton.current?.contains(target)) {
        setMenuOpen(false);
      }
    }

    const desktop = window.matchMedia('(width > 880px)');
    const close = () => setMenuOpen(false);
    desktop.addEventListener('change', close);
    document.addEventListener('keydown', onKeyDown);
    document.addEventListener('focusin', dismissOutside);
    document.addEventListener('pointerdown', dismissOutside);
    return () => {
      desktop.removeEventListener('change', close);
      document.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('focusin', dismissOutside);
      document.removeEventListener('pointerdown', dismissOutside);
    };
  }, [menuOpen]);

  return (
    <header className="site-header">
      <div className="reading-progress" aria-hidden="true"><span /></div>
      <div className="header-inner section-shell">
        <Wordmark />
        <nav
          id="main-navigation"
          ref={menu}
          className={menuOpen ? 'desktop-nav nav-open' : 'desktop-nav'}
          aria-label={menuOpen ? 'Mobile navigation' : 'Main navigation'}
        >
          {navigation.map(({ id, label }) => (
            <a
              key={id}
              href={'#' + id}
              aria-current={activeSection === id ? 'location' : undefined}
              onClick={() => setMenuOpen(false)}
            >
              {label}
            </a>
          ))}
        </nav>
        <a className="signin-link" href={siteConfig.signIn ?? siteConfig.repository}>
          {siteConfig.signIn ? 'Sign in' : 'GitHub'}
          <ArrowUpRight size={16} aria-hidden="true" />
        </a>
        <button
          ref={menuButton}
          type="button"
          aria-controls="main-navigation"
          className="menu-toggle"
          aria-label={menuOpen ? 'Close menu' : 'Open menu'}
          aria-expanded={menuOpen}
          onClick={() => setMenuOpen(open => !open)}
        >
          {menuOpen ? <X /> : <Menu />}
        </button>
      </div>
    </header>
  );
}

export function LandingPage() {
  const [activeEvent, setActiveEvent] = useState<SampleEvent>(sampleEvents[0]);
  const siteRoot = useRef<HTMLDivElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const activeSection=useSiteMicroInteractions(siteRoot);
  const [filter,setFilter]=useState('All events');
  const [reviewed,setReviewed]=useState<string[]>([]);
  const [demoRevision,setDemoRevision]=useState(0);
  const selectEvent = (event: SampleEvent) => {
    setFilter('All events');
    setActiveEvent(event);
  };
  const activeIndex = sampleEvents.indexOf(activeEvent);
  const nextEvent = [...sampleEvents.slice(activeIndex + 1), ...sampleEvents.slice(0, activeIndex)]
    .find(event => !reviewed.includes(event.id));

  function advanceReview(event: SampleEvent) {
    selectEvent(event);
    // The new heading mounts after React has updated the filter and the event list.
    requestAnimationFrame(() => {
      detailHeading.current?.focus({ preventScroll: true });
      detailHeading.current?.scrollIntoView({ block: 'nearest' });
    });
  }

  const visibleEvents=sampleEvents.filter(e=>filter==='All events'||e.type===filter);
  const reduced = useReducedMotion();
  const revealTransition = reduced ? { duration: 0 } : undefined;


  return (
    <div ref={siteRoot} id="top" className="public-redesign" tabIndex={-1}><a href="#main" className="skip-link">Skip to content</a>
      <div className="site-backdrop" aria-hidden="true"><span className="backdrop-glow glow-a" /><span className="backdrop-glow glow-b" /></div>
      <SiteHeader activeSection={activeSection} />
      <main id="main" tabIndex={-1}>
      <section className="hero section-shell" aria-labelledby="hero-title">
        <OptionalHeroVideo/>
        <div className="hero-copy">
          <motion.div initial={reduced?false:{opacity:.82,y:6}} animate={{opacity:1,y:0}} transition={{duration:.42}}>
            <Eyebrow>SSH &amp; TELNET HONEYPOTS</Eyebrow>
          </motion.div>
          <h1 id="hero-title">
            <motion.span className="hero-line hero-line-first" initial={reduced?false:{opacity:.78,y:10}} animate={{opacity:1,y:0}} transition={{duration:.55,delay:reduced?0:.12,ease:'easeOut'}}>From first login</motion.span><br />
            <motion.span className="hero-line hero-line-accent" initial={reduced?false:{opacity:.78,y:10}} animate={{opacity:1,y:0}} transition={{duration:.55,delay:reduced?0:.25,ease:'easeOut'}}>to last command.</motion.span>
          </h1>
          <motion.p className="hero-description" initial={reduced?false:{opacity:.85,y:6}} animate={{opacity:1,y:0}} transition={{duration:reduced?0:.48,delay:reduced?0:.38}}>
            Honeynet groups login attempts and shell commands on a decoy server into a timeline you can investigate.
          </motion.p>
          <div className="hero-actions">
            <a className="button button-primary magnetic-cta" href="#demo"><span className="magnetic-content">Try the demo <ArrowRight size={16} aria-hidden="true"/></span></a>
            <a className="button button-quiet magnetic-cta" href="#how-it-works">
              <span className="magnetic-content">See how it works <ArrowDown size={15} aria-hidden="true" /></span>
            </a>
          </div>
          <div className="hero-footnote">
            <ShieldCheck size={15} aria-hidden="true" />
            <span>Sample data · No sign-in required</span>
          </div>
        </div>
        <NetworkScene />
        <a className="scroll-cue" href="#platform" aria-label="Scroll to platform capabilities"><span>SCROLL TO EXPLORE</span><ArrowDown size={16} aria-hidden="true"/></a>
      </section>

      <section className="signal-strip" aria-label="Product themes">
        <div className="signal-strip-inner">
          <span><span className="strip-dot" /> SSH &amp; TELNET</span>
          <span><span className="strip-dot" /> SESSION TIMELINES</span>
          <span><span className="strip-dot" /> ALERT REVIEW</span>
          <span className="strip-note">HONEYNET / BLACKGRID</span>
        </div>
      </section>

      <section tabIndex={-1} id="platform" className="platform-section section-shell section-space">
        <motion.div className="section-heading split-heading" variants={sectionReveal} initial={false} whileInView={reduced?undefined:"visible"} viewport={{ once: true, amount: 0.3 }} transition={revealTransition}>
          <div><Eyebrow>THE PLATFORM</Eyebrow><h2>What happens<br /><span>inside a honeypot?</span></h2></div>
          <p>Explore one visit to a decoy server. Start with the login, follow the commands, or jump straight to the moment the visitor leaves.</p>
        </motion.div>
        <div className="capability-grid">
          {features.map(({ kind, label, title, copy, action }, index) => (
            <motion.article key={kind} className="capability-card" variants={sectionReveal} initial={false}
              whileInView={reduced ? undefined : "visible"} viewport={{ once:true, amount:.25 }}>
              <CapabilityArt kind={kind} />
              <div className="card-index">0{index + 1} / {label.toUpperCase()}</div>
              <h3>{title}</h3>
              <p>{copy}</p>
              <a href="#how-it-works" className="card-link" onClick={() => selectEvent(sampleEvents[index])}>
                {action} <ArrowRight size={16} aria-hidden="true" />
              </a>
            </motion.article>
          ))}
        </div>
      </section>

      <section tabIndex={-1} id="how-it-works" className="threat-section section-space">
        <div className="section-shell">
          <div className="threat-inner">
            <div className="threat-copy">
              <Eyebrow>HOW IT WORKS</Eyebrow>
              <h2>One visit.<br /><span>18 seconds.</span></h2>
              <p>Choose a moment in the timeline to see what the decoy recorded and what an analyst might ask next.</p>
              <div className="illustrative-note"><CircleDot size={14} /> Sample session · {sampleSession.id}</div>
            </div>
            <div className="session-log">
              <div className="log-header"><span>{sampleSession.protocol} / {sampleSession.source}</span><span>14:32 UTC</span></div>
              <div role="group" aria-label="Session timeline">
                {sampleEvents.map(event => (
                  <button key={event.id} type="button" aria-pressed={event.id === activeEvent.id}
                    className={'log-entry event-' + event.color} onClick={() => selectEvent(event)}>
                    <time>{event.time}</time><i aria-hidden="true"/><span>{event.summary}</span>
                    <ChevronRight size={16} aria-hidden="true" />
                  </button>
                ))}
              </div>
              <div className="log-reading" aria-live="polite">
                <code>{activeEvent.evidence}</code>
                <p>{activeEvent.question}</p>
                <a className="text-action" href="#demo">Review this event <ArrowDown size={16} aria-hidden="true" /></a>
              </div>
            </div>
          </div>
          <div className="pipeline-wrap">
            <PipelineVisual />
          </div>
        </div>
      </section>

      <section tabIndex={-1} id="demo" className="demo-section section-space">
        <div className="demo-shell section-shell">
          <motion.div className="section-heading split-heading demo-heading" variants={sectionReveal} initial={false} whileInView={reduced?undefined:"visible"} viewport={{ once: true, amount: 0.25 }}>
            <div><Eyebrow>INTERACTIVE DEMO</Eyebrow><h2>Take the <span>analyst’s seat.</span></h2></div>
            <p>Select an event, inspect the evidence and mark it reviewed. Your progress stays on this page until you reset or reload.</p>
          </motion.div>
          <div className="simulator">
            <div className="sim-topbar"><div className="sim-product"><span className="sim-product-mark"><ScanLine size={15} /></span><span>HONEYNET <b>/</b> OBSERVATION VIEW</span></div><div className="sim-status"><span className="status-lamp" /> SYNTHETIC DEMONSTRATION</div></div>
            <div className="demo-controls">
              <label htmlFor="event-filter">Filter example events</label>
              <select id="event-filter" value={filter} onChange={e => {
                const value = e.target.value;
                setFilter(value);
                if (value !== 'All events') setActiveEvent(sampleEvents.find(event => event.type === value) ?? sampleEvents[0]);
              }}>
                <option>All events</option>
                {sampleEvents.map(event => <option key={event.id} value={event.type}>{event.label}</option>)}
              </select>
              <span role="status">{reviewed.length} of {sampleEvents.length} examples reviewed</span>
              <button className="button button-quiet" type="button" onClick={() => {
                setReviewed([]);
                selectEvent(sampleEvents[0]);
                setDemoRevision(value => value + 1);
              }}>Reset demo</button>
            </div>
            <div className="sim-body">
              <div className="event-column">
                <div className="sim-column-head"><span>OBSERVED EVENTS</span><span>{visibleEvents.length} {visibleEvents.length === 1 ? "SAMPLE" : "SAMPLES"}</span></div>
                <div className="event-list" role="group" aria-label="Synthetic sample events">
                  {visibleEvents.map((event) => (
                    <button key={event.id} className={`event-row ${activeEvent.id === event.id ? 'event-active' : ''}`} onClick={() => setActiveEvent(event)} type="button" aria-pressed={activeEvent.id === event.id}>
                      <span className={`event-icon event-${event.color}`}><Activity size={16} /></span><span className="event-main"><span className="event-kind">{event.type}</span><strong>{event.title}</strong><small>{event.time} <i>/</i> {sampleSession.source}{reviewed.includes(event.id)?" · Reviewed":""}</small></span><ChevronRight className="event-chevron" size={15} />
                    </button>
                  ))}
                </div>
                <div className="sim-sidebar-note"><Fingerprint size={15} /><span>All three examples come from the same fictional visit.</span></div>
              </div>
              <div className="event-detail" role="region" aria-label="Selected synthetic event" aria-live="polite">
                <div className="detail-label-row">
                  <span>EVENT DETAIL</span>
                  <span className={`detail-level level-${activeEvent.color}`}>{activeEvent.level}</span>
                </div>
                <motion.div key={activeEvent.id} initial={reduced?false:{opacity:.9,y:5}} animate={{ opacity: 1, y: 0 }} transition={{ duration: reduced ? 0 : 0.25 }} className="detail-content">
                  <div className="detail-id">{sampleSession.id} <span>·</span> {activeEvent.time} UTC</div>
                  <h3 ref={detailHeading} tabIndex={-1}>{activeEvent.title}</h3>
                  <p>{activeEvent.detail}</p>
                  <div className="detail-signal"><Activity size={18} aria-hidden="true" /><code>{activeEvent.evidence}</code></div>
                </motion.div>
                <div className="review-actions">
                  <button type="button" className="button button-primary" disabled={reviewed.includes(activeEvent.id)}
                    onClick={() => setReviewed(previous => [...previous, activeEvent.id])}>
                    {reviewed.includes(activeEvent.id) ? "Reviewed" : "Mark reviewed"} <Check size={16} aria-hidden="true"/>
                  </button>
                  {reviewed.includes(activeEvent.id) && (nextEvent ?
                    <button type="button" className="button button-quiet" onClick={() => advanceReview(nextEvent)}>
                      Next event <ArrowRight size={16} aria-hidden="true" />
                    </button> : <a className="button button-quiet" href="#blackgrid">Explore BLACKGRID <ArrowDown size={16} aria-hidden="true" /></a>)}
                </div>
              </div>
            </div>
            <ObservationSimulator key={activeEvent.id+":"+demoRevision} event={activeEvent}/>
            <div className="sim-footbar"><span><span className="sim-lock"><LockKeyhole size={12} /></span> Local simulation</span><span>SAMPLE DATA ONLY</span></div>
          </div>
        </div>
      </section>

      <section tabIndex={-1} id="blackgrid" className="blackgrid-section section-shell section-space">
        <div className="blackgrid-layout">
          <motion.div className="blackgrid-copy" variants={sectionReveal} initial={false} whileInView={reduced?undefined:"visible"} viewport={{ once: true, amount: 0.3 }}>
            <Eyebrow>ANALYST WORKSPACE</Eyebrow>
            <h2>Inside <span>BLACKGRID.</span></h2>
            <p>BLACKGRID is where analysts review activity across decoys. Switch views to see how a login appears in the event feed, how the session fits together and what a classifier might suggest.</p>
            <a className="text-action" href={siteConfig.walkthrough ?? siteConfig.signIn ?? '#demo'}>
              {siteConfig.walkthrough ? 'Watch the walkthrough' : siteConfig.signIn ? 'Sign in to the workspace' : 'Return to the demo'}
              <ArrowUpRight size={16} aria-hidden="true"/>
            </a>
          </motion.div>
          <BlackgridShowcase/>
        </div>
      </section>

      <section tabIndex={-1} id="about" className="principles-section section-space">
        <div className="principles-inner section-shell">
          <motion.div className="principles-heading" variants={sectionReveal} initial={false} whileInView={reduced?undefined:"visible"} viewport={{ once: true, amount: 0.3 }}>
            <Eyebrow>ABOUT HONEYNET</Eyebrow>
            <h2>A lab for studying<br /><span>decoy traffic.</span></h2>
            <p>Honeynet is a research project for exploring how people and automated tools interact with SSH and Telnet servers.</p>
          </motion.div>
          <motion.div className="principles-list" variants={sectionReveal} initial={false} whileInView={reduced?undefined:"visible"} viewport={{ once: true, amount: 0.2 }}>
            <details open>
              <summary>What is a honeypot?</summary>
              <p>A honeypot is a decoy that imitates a service. Researchers can study the commands visitors enter without giving them access to a real working server.</p>
            </details>
            <details>
              <summary>Where does the demo data come from?</summary>
              <p>The examples are fictional and run in your browser. The demo never executes shell commands or contacts a live sensor. Resetting the demo clears your review progress.</p>
            </details>
            <details>
              <summary>Who can access the workspace?</summary>
              <p>Operators sign in to BLACKGRID. Their role determines whether they can view activity, investigate events or administer accounts. The homepage demo works without an account.</p>
            </details>
            <details>
              <summary>Does a flagged session prove an attack?</summary>
              <p>No. Ordinary administrative checks can resemble discovery activity. Analysts compare the sequence, timing and surrounding evidence before deciding what to investigate.</p>
            </details>
          </motion.div>
        </div>
      </section>

      <section tabIndex={-1} id="open-source" className="research-section section-shell section-space">
        <motion.div className="research-card" variants={sectionReveal} initial={false} whileInView={reduced?undefined:"visible"} viewport={{ once: true, amount: 0.25 }}>
          <div className="research-orbit" aria-hidden="true"><span /><span /><span /><i /></div>
          <div className="research-copy">
            <Eyebrow>RESEARCH &amp; TECHNOLOGY</Eyebrow>
            <h2>How we <span>test the model.</span></h2>
            <p>We compare an experimental Random Forest classifier with a set of fixed rules on synthetic sessions and hand-written scenarios. Its scores are uncalibrated. Independent evaluation on real traffic is still pending.</p>
            <div className="research-tags"><span>FastAPI</span><span>React</span><span>Random Forest</span></div>
          </div>
          <div className="research-link">
            <a className="repo-link" href={siteConfig.repository}><GitBranch size={20} aria-hidden="true"/>
              <div><strong>Honeynet on GitHub</strong><span>Explore the source code</span></div>
              <ArrowUpRight size={18} aria-hidden="true"/>
            </a>
          </div>
        </motion.div>
      </section>

      <section className="closing-section section-shell">
        <div className="closing-rule" />
        <motion.div className="closing-content" variants={sectionReveal} initial={false} whileInView={reduced?undefined:"visible"} viewport={{ once: true, amount: 0.3 }}>
          <div><Eyebrow>TRY HONEYNET</Eyebrow><h2>What would you<br /><span>investigate first?</span></h2></div>
          <a className="button button-primary closing-button magnetic-cta" href="#demo"><span className="magnetic-content">Open the demo <ArrowRight size={16} aria-hidden="true"/></span></a>
        </motion.div>
        <div className="closing-mark"><span>HN</span><i /></div>
      </section>

      </main>
      <footer className="site-footer section-shell">
        <div className="footer-main"><Wordmark /><p>{siteConfig.signIn?<a href={siteConfig.signIn}>Sign in to BLACKGRID</a>:<a href="#demo">Explore the demo</a>}</p></div>
        <nav className="footer-links" aria-label="Footer">
          {navigation.map(({ id, label }) => <a key={id} href={'#' + id}>{label}</a>)}
          <a href="#open-source">Research</a>
          <a href={siteConfig.repository}>GitHub <ArrowUpRight size={13} aria-hidden="true"/></a>
        </nav>
        <div className="footer-bottom"><span>© HONEYNET · PRODUCT DEMO</span><span>FICTIONAL SESSION <i>·</i> LOCAL DEMO</span><a href="#top" className="back-top">BACK TO TOP <ArrowUpRight size={13} /></a></div>
      </footer>
    </div>
  );
}
