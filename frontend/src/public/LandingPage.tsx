import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { AnimatePresence, MotionConfig, motion, useReducedMotion } from 'motion/react';
import { ArrowDown, ArrowRight, ArrowUpRight, GitBranch, LockKeyhole, Menu, ShieldCheck, X } from 'lucide-react';
import { siteConfig } from './siteConfig';
import { EXPLODED_STAGES } from './v4Data';
import { MOTION_EASING, MOTION_SPRING, MOTION_TIMING } from './motionTokens';
import { HoneynetCoreFallback } from './HoneynetCoreFallback';
import { SoftwareShowcase } from './SoftwareShowcase';
import { LocalIntelligenceSection } from './LocalIntelligenceSection';
import { ArchitectureDiagram, CapabilitiesSection } from './CapabilitiesAndArchitecture';
import { navigation, useSiteMicroInteractions, type Section } from './SiteMicroInteractions';

const HoneynetCore3D = lazy(() =>
  import('./HoneynetCore3D').then((m) => ({ default: m.HoneynetCore3D })),
);

function HoneynetWordmark({ reduced }: { reduced: boolean | null }) {
  return (
    <a className="hn-wordmark" href="#top" aria-label="Honeynet home">
      <svg className="hn-brand-svg" width="26" height="26" viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <motion.polygon
          points="16,2 28,9 28,23 16,30 4,23 4,9"
          stroke="#F2F1ED"
          strokeWidth="1.6"
          fill="#101010"
          initial={reduced ? false : { pathLength: 0, opacity: 0.4 }}
          animate={{ pathLength: 1, opacity: 1 }}
          transition={{ duration: reduced ? 0 : 0.45, ease: MOTION_EASING.entrance }}
        />
        <motion.polygon
          points="16,8 23,12 23,20 16,24 9,20 9,12"
          stroke="#FF9D00"
          strokeWidth="1.6"
          fill="rgba(255,157,0,0.12)"
          initial={reduced ? false : { pathLength: 0, scale: 0.85, opacity: 0 }}
          animate={{ pathLength: 1, scale: 1, opacity: 1 }}
          transition={{ duration: reduced ? 0 : 0.42, delay: reduced ? 0 : 0.22, ease: MOTION_EASING.entrance }}
        />
        <motion.circle
          className="hn-brand-core"
          cx="16"
          cy="16"
          r="2.3"
          fill="#FF9D00"
          initial={reduced ? false : { scale: 0, opacity: 0 }}
          animate={{ scale: 1, opacity: 1 }}
          transition={{ duration: reduced ? 0 : 0.25, delay: reduced ? 0 : 0.55, ease: MOTION_EASING.entrance }}
        />
      </svg>
      <span>HONEYNET</span>
    </a>
  );
}

function PrivateWorkspaceDialog({ onClose }: { onClose: () => void }) {
  const dialogRef = useRef<HTMLDialogElement>(null);

  useLayoutEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    el.showModal();
    return () => {
      if (el.open) el.close();
    };
  }, []);

  return (
    <dialog
      ref={dialogRef}
      className="hn-workspace-dialog"
      aria-labelledby="hn-private-ws-title"
      onCancel={onClose}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="hn-workspace-dialog-card">
        <header className="hn-workspace-dialog-head">
          <div className="hn-workspace-dialog-kicker hn-mono">
            <LockKeyhole size={14} aria-hidden="true" />
            <span>PRIVATE WORKSPACE ACCESS</span>
          </div>
          <button type="button" className="hn-dialog-close" aria-label="Close dialog" onClick={onClose}>
            <X size={16} />
          </button>
        </header>
        <h2 id="hn-private-ws-title">Operator sign-in is hosted privately.</h2>
        <p>
          This public website runs completely isolated from operational honeypot infrastructure and does not expose live telemetry or authentication endpoints.
        </p>
        <p>
          Authorized analysts and administrators sign in through their organization&apos;s private deployment URL or local operator console using MFA-protected credentials.
        </p>
        <div className="hn-workspace-dialog-actions">
          <a className="hn-btn hn-btn-amber hn-btn-sm" href="#demo" onClick={onClose}>
            <span>Open Demo</span>
            <ArrowRight size={14} aria-hidden="true" />
          </a>
          <a className="hn-btn hn-btn-ghost hn-btn-sm" href={siteConfig.repository}>
            <span>GitHub</span>
            <ArrowUpRight size={14} aria-hidden="true" />
          </a>
        </div>
      </div>
    </dialog>
  );
}

function SiteHeader({
  activeSection,
  scrolled,
  reduced,
  onOpenPrivateInfo,
}: {
  activeSection: Section;
  scrolled: boolean;
  reduced: boolean | null;
  onOpenPrivateInfo: () => void;
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [hoveredNav, setHoveredNav] = useState<string | null>(null);
  const menuBtnRef = useRef<HTMLButtonElement>(null);
  const navRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!menuOpen) return;
    navRef.current?.querySelector('a')?.focus({ preventScroll: true });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMenuOpen(false);
        menuBtnRef.current?.focus({ preventScroll: true });
      }
    };
    const onPointerDown = (e: Event) => {
      if (e.target instanceof Node && !navRef.current?.contains(e.target) && !menuBtnRef.current?.contains(e.target)) {
        setMenuOpen(false);
      }
    };
    const mq = window.matchMedia('(min-width: 901px)');
    const onMq = () => { if (mq.matches) setMenuOpen(false); };

    mq.addEventListener('change', onMq);
    document.addEventListener('keydown', onKeyDown);
    document.addEventListener('pointerdown', onPointerDown);
    return () => {
      mq.removeEventListener('change', onMq);
      document.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('pointerdown', onPointerDown);
    };
  }, [menuOpen]);

  const highlightedNav = hoveredNav ?? (navigation.some((n) => n.id === activeSection) ? activeSection : null);

  return (
    <header className={`hn-header ${scrolled ? 'is-scrolled' : ''}`}>
      <div className="hn-reading-progress" aria-hidden="true"><span /></div>
      <div className="hn-header-inner hn-shell">
        <HoneynetWordmark reduced={reduced} />

        <nav
          id="hn-primary-nav"
          ref={navRef}
          className={`hn-nav ${menuOpen ? 'is-open' : ''}`}
          aria-label={menuOpen ? 'Mobile navigation' : 'Main navigation'}
          onMouseLeave={() => setHoveredNav(null)}
        >
          {navigation.map(({ id, label }, idx) => {
            const isActive = activeSection === id;
            const showBar = highlightedNav === id;
            return (
              <motion.a
                key={id}
                href={`#${id}`}
                aria-current={isActive ? 'location' : undefined}
                className="hn-nav-link"
                onMouseEnter={() => setHoveredNav(id)}
                onClick={() => setMenuOpen(false)}
                initial={menuOpen && !reduced ? { opacity: 0, x: -8 } : false}
                animate={{ opacity: 1, x: 0 }}
                transition={{ duration: 0.2, delay: menuOpen && !reduced ? idx * 0.04 : 0 }}
              >
                <span>{label}</span>
                {showBar && (
                  <motion.span
                    layoutId="hn-nav-underline"
                    className="hn-nav-underline"
                    transition={reduced ? { duration: 0 } : MOTION_SPRING}
                  />
                )}
              </motion.a>
            );
          })}
        </nav>

        <div className="hn-header-actions">
          <a className="hn-nav-signin" href={siteConfig.repository}>
            GitHub <ArrowUpRight size={14} aria-hidden="true" />
          </a>
          {siteConfig.signIn ? (
            <a className="hn-btn hn-btn-ghost hn-btn-sm" href={siteConfig.signIn}>
              Sign In
            </a>
          ) : (
            <button type="button" className="hn-btn hn-btn-ghost hn-btn-sm" onClick={onOpenPrivateInfo}>
              Sign In
            </button>
          )}
          <a className="hn-btn hn-btn-amber hn-btn-sm hn-magnetic" href="#demo">
            <span className="hn-btn-inner">Open Demo</span>
          </a>
          <button
            ref={menuBtnRef}
            type="button"
            className="hn-menu-toggle"
            aria-controls="hn-primary-nav"
            aria-expanded={menuOpen}
            aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            onClick={() => setMenuOpen((o) => !o)}
          >
            <AnimatePresence mode="wait" initial={false}>
              <motion.span
                key={menuOpen ? 'close' : 'open'}
                initial={reduced ? false : { rotate: -45, opacity: 0 }}
                animate={{ rotate: 0, opacity: 1 }}
                exit={reduced ? undefined : { rotate: 45, opacity: 0 }}
                transition={{ duration: MOTION_TIMING.instantMs / 1000 }}
                style={{ display: 'inline-flex' }}
              >
                {menuOpen ? <X size={18} /> : <Menu size={18} />}
              </motion.span>
            </AnimatePresence>
          </button>
        </div>
      </div>
    </header>
  );
}

export function LandingPage() {
  const rootRef = useRef<HTMLDivElement>(null);
  const storyBandRef = useRef<HTMLDivElement>(null);
  const scrollProgressRef = useRef<number>(0);
  const [activeStage, setActiveStage] = useState<number>(0);
  const [workspaceInfoOpen, setWorkspaceInfoOpen] = useState(false);
  const { activeSection, scrolled } = useSiteMicroInteractions(rootRef);
  const reduced = useReducedMotion();

  useEffect(() => {
    let raf = 0;
    let lastStage = 0;

    const compute = () => {
      raf = 0;
      const band = storyBandRef.current;
      if (!band) return;
      const rect = band.getBoundingClientRect();
      const totalScrollable = Math.max(1, rect.height - window.innerHeight);
      const raw = Math.max(0, Math.min(1, -rect.top / totalScrollable));
      scrollProgressRef.current = raw;

      const stage =
        raw < 0.14 ? 0 :
        raw < 0.36 ? 1 :
        raw < 0.60 ? 2 :
        raw < 0.84 ? 3 : 4;
      if (stage !== lastStage) {
        lastStage = stage;
        setActiveStage(stage);
      }
    };

    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(compute);
    };
    window.addEventListener('scroll', schedule, { passive: true });
    window.addEventListener('resize', schedule, { passive: true });
    compute();
    return () => {
      if (raf) cancelAnimationFrame(raf);
      window.removeEventListener('scroll', schedule);
      window.removeEventListener('resize', schedule);
    };
  }, []);

  return (
    <MotionConfig reducedMotion="user">
      <div ref={rootRef} id="top" className="hn-v4" tabIndex={-1}>
        <a href="#main" className="hn-skip-link">Skip to content</a>

        <SiteHeader
          activeSection={activeSection}
          scrolled={scrolled}
          reduced={reduced}
          onOpenPrivateInfo={() => setWorkspaceInfoOpen(true)}
        />
        {workspaceInfoOpen && <PrivateWorkspaceDialog onClose={() => setWorkspaceInfoOpen(false)} />}

        <main id="main" tabIndex={-1}>
          <div ref={storyBandRef} className="hn-story-band">
            <div className="hn-shell hn-story-grid">
              <div className="hn-story-narrative">
                <section className="hn-hero-copy" aria-labelledby="hero-title">
                  <motion.div
                    className="hn-eyebrow"
                    initial={reduced ? false : { opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: MOTION_TIMING.panelMs / 1000, ease: MOTION_EASING.entrance }}
                  >
                    <span className="hn-eyebrow-bar" />
                    <span>HONEYNET / SECURITY RESEARCH PLATFORM</span>
                  </motion.div>

                  <h1 id="hero-title" className="hn-hero-title">
                    <motion.span
                      className="hn-title-line"
                      initial={reduced ? false : { opacity: 0, y: 14 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: MOTION_TIMING.contentRevealMs / 1000, delay: reduced ? 0 : 0.14, ease: MOTION_EASING.entrance }}
                    >
                      Observe the intrusion.
                    </motion.span>
                    <motion.span
                      className="hn-title-line hn-title-muted"
                      initial={reduced ? false : { opacity: 0, y: 14 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: MOTION_TIMING.contentRevealMs / 1000, delay: reduced ? 0 : 0.26, ease: MOTION_EASING.entrance }}
                    >
                      Understand the behavior.
                    </motion.span>
                  </h1>

                  <motion.p
                    className="hn-hero-sub"
                    initial={reduced ? false : { opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: MOTION_TIMING.contentRevealMs / 1000, delay: reduced ? 0 : 0.42, ease: MOTION_EASING.entrance }}
                  >
                    An intelligent honeypot that captures suspicious activity, reconstructs sessions and investigates security evidence using local AI.
                  </motion.p>

                  <motion.div
                    className="hn-hero-actions"
                    initial={reduced ? false : { opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: MOTION_TIMING.contentRevealMs / 1000, delay: reduced ? 0 : 0.52, ease: MOTION_EASING.entrance }}
                  >
                    <a className="hn-btn hn-btn-amber hn-magnetic" href="#demo">
                      <span className="hn-btn-inner">
                        <span>Explore the demo</span>
                        <ArrowRight className="hn-btn-icon" size={16} aria-hidden="true" />
                      </span>
                    </a>
                    <a className="hn-btn hn-btn-ghost" href="#how-it-works">
                      <span>How it works</span>
                      <ArrowDown className="hn-btn-icon-down" size={15} aria-hidden="true" />
                    </a>
                  </motion.div>

                  <div className="hn-hero-footnote">
                    <ShieldCheck size={14} aria-hidden="true" />
                    <span>Conceptual architecture · Isolated synthetic demo</span>
                  </div>

                  <a className="hn-scroll-cue" href="#how-it-works">
                    <span className="hn-mono">SCROLL TO DISASSEMBLE</span>
                    <ArrowDown size={14} aria-hidden="true" />
                  </a>
                </section>

                <div className="hn-core-mobile-slot">
                  <Suspense fallback={<HoneynetCoreFallback activeStage={activeStage} />}>
                    <HoneynetCore3D scrollProgressRef={scrollProgressRef} activeStage={activeStage} />
                  </Suspense>
                </div>

                <section id="how-it-works" className="hn-stages" aria-label="Honeynet layered architecture">
                  {EXPLODED_STAGES.map((stage, idx) => {
                    const stageNum = idx + 1;
                    const isCurrent = activeStage === stageNum;
                    return (
                      <article
                        key={stage.id}
                        className={`hn-stage-block ${isCurrent ? 'is-active' : ''}`}
                      >
                        <div className="hn-stage-code hn-mono">{stage.code}</div>
                        <div className="hn-stage-layer hn-mono">{stage.layerLabel}</div>
                        <h2>{stage.heading}</h2>
                        <p>{stage.description}</p>
                        <div className="hn-stage-note hn-mono">{stage.telemetryNote}</div>
                      </article>
                    );
                  })}
                </section>
              </div>

              <div className="hn-story-visual" aria-label="Interactive 3D Honeynet Core">
                <div className="hn-sticky-core">
                  <div className="hn-core-atmosphere" aria-hidden="true" />
                  <div className="hn-core-stage-label hn-mono" aria-hidden="true">
                    {activeStage === 0 ? 'HONEYNET CORE // CONCEPTUAL MODEL' : EXPLODED_STAGES[activeStage - 1]?.code}
                  </div>
                  <Suspense fallback={<HoneynetCoreFallback activeStage={activeStage} />}>
                    <HoneynetCore3D scrollProgressRef={scrollProgressRef} activeStage={activeStage} />
                  </Suspense>
                </div>
              </div>
            </div>
          </div>

          <section id="demo" className="hn-section hn-section-surface" aria-labelledby="demo-heading">
            <div className="hn-shell">
              <div className="hn-section-head">
                <div>
                  <div className="hn-eyebrow"><span className="hn-eyebrow-bar" /><span>INVESTIGATION WORKSPACE</span></div>
                  <h2 id="demo-heading">Follow the evidence.</h2>
                </div>
                <p>
                  Inspect synthetic session HN-0419. Scrub the replay timeline, verify rule triggers, inspect ATT&amp;CK mappings, and compare historical matches.
                </p>
              </div>
              <SoftwareShowcase />
            </div>
          </section>

          <section id="intelligence" className="hn-section" aria-labelledby="intel-heading">
            <div className="hn-shell">
              <div className="hn-section-head">
                <div>
                  <div className="hn-eyebrow"><span className="hn-eyebrow-bar" /><span>LOCAL AI ENGINE</span></div>
                  <h2 id="intel-heading">Intelligence that runs locally.</h2>
                </div>
                <p>
                  Structured telemetry flows through deterministic rules, Random Forest scoring, and historical memory before optional local Ollama inference explains the evidence.
                </p>
              </div>
              <LocalIntelligenceSection />
            </div>
          </section>

          <section id="platform" className="hn-section hn-section-surface" aria-labelledby="cap-heading">
            <div className="hn-shell">
              <div className="hn-section-head">
                <div>
                  <div className="hn-eyebrow"><span className="hn-eyebrow-bar" /><span>PLATFORM CAPABILITIES</span></div>
                  <h2 id="cap-heading">Eight integrated modules.</h2>
                </div>
                <p>
                  Select any capability to inspect its operational contract and sample output.
                </p>
              </div>
              <CapabilitiesSection />
            </div>
          </section>

          <section id="architecture" className="hn-section" aria-labelledby="arch-heading">
            <div className="hn-shell">
              <div className="hn-section-head">
                <div>
                  <div className="hn-eyebrow"><span className="hn-eyebrow-bar" /><span>SYSTEM ARCHITECTURE</span></div>
                  <h2 id="arch-heading">Isolated by design.</h2>
                </div>
                <p>
                  Every component in the pipeline separates untrusted decoy interaction from analyst storage, ML scoring, and localhost AI inference.
                </p>
              </div>
              <ArchitectureDiagram />

              <div className="hn-closing-cta">
                <div>
                  <div className="hn-eyebrow"><span className="hn-eyebrow-bar" /><span>GET STARTED</span></div>
                  <h2>Explore the evidence.</h2>
                </div>
                <div className="hn-closing-actions">
                  <a className="hn-btn hn-btn-amber hn-magnetic" href="#demo">
                    <span className="hn-btn-inner">
                      <span>Open demo</span>
                      <ArrowRight className="hn-btn-icon" size={16} aria-hidden="true" />
                    </span>
                  </a>
                  {siteConfig.signIn ? (
                    <a className="hn-btn hn-btn-ghost" href={siteConfig.signIn}>
                      <span>Sign in</span>
                      <ArrowUpRight size={15} aria-hidden="true" />
                    </a>
                  ) : (
                    <a className="hn-btn hn-btn-ghost" href={siteConfig.repository}>
                      <GitBranch size={15} aria-hidden="true" />
                      <span>View repository</span>
                    </a>
                  )}
                </div>
              </div>
            </div>
          </section>
        </main>

        <footer className="hn-footer">
          <div className="hn-shell hn-footer-inner">
            <div className="hn-footer-brand">
              <HoneynetWordmark reduced={reduced} />
              <p>Honeynet — Security research platform for isolated honeypot telemetry and AI-assisted investigation.</p>
            </div>
            <nav className="hn-footer-links" aria-label="Footer navigation">
              {navigation.map(({ id, label }) => (
                <a key={id} href={`#${id}`}>{label}</a>
              ))}
              <a href="#demo">Demo</a>
              <a href={siteConfig.repository}>GitHub <ArrowUpRight size={12} aria-hidden="true" /></a>
            </nav>
            <div className="hn-footer-meta hn-mono">
              <span>SYNTHETIC PUBLIC DEMO · NO LIVE TELEMETRY EXPOSED</span>
              <a href="#top">BACK TO TOP</a>
            </div>
          </div>
        </footer>
      </div>
    </MotionConfig>
  );
}
