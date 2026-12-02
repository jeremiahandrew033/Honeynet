import { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { Laptop, Hexagon, BrainCircuit, ShieldAlert, Play, Pause, RotateCcw, ArrowRight, ArrowLeft } from 'lucide-react';
import './RoleExperience.css';

const scenarios = [
  { name: 'Password guessing attempt', description: 'See how repeated failed logins can become a signal for investigation.', counts: [24, 0, 0], label: 'Investigation recommended', tone: 'warning', steps: ['A device connects to the decoy server.', 'The sample shows 24 unsuccessful login attempts.', 'Repeated login attempts are examined as a behavior indicator.', 'This scripted example flags the session for investigation.'] },
  { name: 'Suspicious system discovery', description: 'Explore why unusual discovery behavior may attract attention.', counts: [1, 6, 0], label: 'Suspicious sample activity', tone: 'warning', steps: ['A device connects to the decoy server.', 'The sample records six commands, including discovery-related behavior.', 'The example highlights discovery as a behavior indicator.', 'This scripted example recommends reviewing the session.'] },
  { name: 'Low-risk interaction', description: 'Understand that not every connection is necessarily a threat.', counts: [1, 1, 0], label: 'Benign sample classification', tone: 'normal', steps: ['A device connects to the decoy server.', 'The sample records one login attempt and one command.', 'The example contains limited behavior indicators.', 'This scripted example assigns a benign label, not a guarantee of safety.'] },
] as const;
const stages = [{ name: 'Connect', icon: Laptop }, { name: 'Capture', icon: Hexagon }, { name: 'Analyze', icon: BrainCircuit }, { name: 'Result', icon: ShieldAlert }];

export function SampleDemo({ animate }: { animate: boolean }) {
  const [scenario, setScenario] = useState(0);
  const [step, setStep] = useState(-1);
  const [playing, setPlaying] = useState(false);
  const sample = scenarios[scenario];
  useEffect(() => {
    if (!animate || !playing || step < 0 || step >= 3) return;
    const timer = window.setTimeout(() => { setStep(step + 1); if (step === 2) setPlaying(false); }, 4000);
    return () => window.clearTimeout(timer);
  }, [animate, playing, step]);
  useEffect(() => {
    const stop = () => { if (document.hidden) setPlaying(false); };
    document.addEventListener('visibilitychange', stop);
    return () => document.removeEventListener('visibilitychange', stop);
  }, []);
  const move = (next: number) => { setPlaying(false); setStep(next); };
  return <section className="sample-demo" aria-label="Isolated simulated demonstration">
    <div className="viewer-section-heading"><div><div className="viewer-eyebrow">SIMULATION LAB / SAMPLE DATA ONLY</div><h2>Experience Honeynet in action</h2></div><span className="sample-badge">SIMULATED · NOT LIVE</span></div>
    <p>Pick a scenario and follow the detection journey. No real connection is made, no live model is called, and no records are written to the database.</p>
    <div className="sample-options" aria-label="Demo scenario">
      {scenarios.map((item, index) => <button type="button" key={item.name} className={scenario === index ? 'selected' : ''} aria-pressed={scenario === index} onClick={() => { setScenario(index); move(-1); }}><strong>{item.name}</strong><span>{item.description}</span></button>)}
    </div>
    <div className="sample-track" aria-label="Simulation stages">
      {stages.map(({ name, icon: Icon }, index) => <div key={name} className={'sample-stage' + (index === step ? ' active' : '') + (index < step ? ' completed' : '')}><span><Icon size={28} aria-hidden="true" /></span><strong>{name}</strong>{index === step && <small>Current stage</small>}</div>)}
    </div>
    <AnimatePresence mode="wait" initial={false}>
      <motion.div className="sample-detail" key={scenario + ':' + step} initial={animate ? { opacity: 0, y: 8 } : false} animate={{ opacity: 1, y: 0 }} exit={animate ? { opacity: 0 } : undefined} transition={{ duration: animate ? .25 : 0 }} aria-live="polite">
        <span className="viewer-eyebrow">{step < 0 ? 'READY TO START' : 'STAGE ' + (step + 1) + ' / 4'}</span>
        <h3>{step < 0 ? sample.name : sample.steps[step]}</h3>
        {step >= 1 && <div className="sample-counts">{['Login attempts', 'Commands', 'Downloads'].map((label, i) => <div key={label}><strong>{sample.counts[i]}</strong><span>{label}</span></div>)}</div>}
        {step === 3 && <p className={'sample-result ' + sample.tone}>Scripted result: {sample.label}</p>}
      </motion.div>
    </AnimatePresence>
    <div className="viewer-controls">
      <button type="button" className="viewer-button" disabled={step < 1} onClick={() => move(step - 1)}><ArrowLeft size={16} /> Previous</button>
      {animate && step >= 0 && step < 3 && <button type="button" className="viewer-button" onClick={() => setPlaying(!playing)}>{playing ? <Pause size={16} /> : <Play size={16} />}{playing ? 'Pause' : 'Auto play'}</button>}
      <button type="button" className="viewer-button primary" onClick={() => { if (step < 0) { setStep(0); setPlaying(animate); } else move(step === 3 ? -1 : step + 1); }}>{step < 0 ? <Play size={16} /> : step === 3 ? <RotateCcw size={16} /> : <ArrowRight size={16} />}{step < 0 ? 'Launch demo' : step === 3 ? 'Reset demo' : 'Next stage'}</button>
    </div>
    <p className="viewer-hint">All counts and results in this panel are fixed educational examples, separate from actual system statistics below.</p>
  </section>;
}
