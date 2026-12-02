import { useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { Activity, ShieldAlert, Eye } from 'lucide-react';
import type { AlertRecord, SessionRecord } from './types';

function describe(session: SessionRecord) {
  switch (session.predicted_label) {
    case 'MALICIOUS': return { title: 'Potentially harmful activity', tone: 'danger', detail: 'The model classified this session as malicious. Review the recorded evidence before drawing a conclusion.' };
    case 'SUSPICIOUS': return { title: 'Activity worth investigating', tone: 'warning', detail: 'The model identified this session as suspicious. An analyst should review the behavior in context.' };
    case 'BENIGN': return { title: 'Activity classified as benign', tone: 'normal', detail: 'The model classified this session as benign. This does not guarantee that the activity was harmless.' };
    default: return { title: 'Not yet classified', tone: 'normal', detail: 'No recognized model classification is available for this session.' };
  }
}

const evidence = (session: SessionRecord) => [
  session.has_suspicious_tool === 1 ? 'A tool associated with suspicious activity was recorded.' : '',
  session.has_root_attempt === 1 ? 'An attempt to obtain elevated privileges was recorded.' : '',
  session.has_recon_command === 1 ? 'A command associated with system discovery was recorded.' : '',
].filter(Boolean);

export function ThreatSummary({ sessions, alerts, lastSync, animate }: { sessions: SessionRecord[]; alerts: AlertRecord[]; lastSync: string; animate: boolean }) {
  const [selectedId, setSelectedId] = useState('');
  const loaded = Array.isArray(sessions) ? sessions : [];
  const records = Array.isArray(alerts) ? alerts : [];
  const session = loaded.find(s => s.session_id === selectedId) ?? loaded.find(s => s.predicted_label === 'MALICIOUS' || s.predicted_label === 'SUSPICIOUS') ?? loaded[0];
  if (!session) return (
    <section className="viewer-summary">
      <h2>Understand recorded activity</h2>
      <p>{lastSync ? 'No session is available in the current response. There is nothing to summarize yet.' : 'Waiting for session data from Honeynet.'}</p>
    </section>
  );
  const classification = describe(session);
  const signals = evidence(session);
  const matching = records.filter(a => a.session_id === session.session_id);
  const count = (value: number) => Number.isFinite(value) ? value.toLocaleString() : '—';
  return (
    <section className="viewer-summary">
      <div className="viewer-section-heading"><h2>Understand recorded activity</h2><span className="viewer-hint">ACTUAL SESSION DATA · RULE-BASED EXPLANATION</span></div>
      <p>Choose a recorded interaction to see what happened and how Honeynet classified it. This summary uses stored facts, not a new AI prediction.</p>
      <label className="viewer-summary-select">Choose an observed session
        <select value={session.session_id} onChange={e => setSelectedId(e.target.value)}>
          {loaded.map((item, index) => <option key={item.session_id} value={item.session_id}>Session {index + 1} — {item.predicted_label === 'MALICIOUS' ? 'Potentially harmful' : item.predicted_label === 'SUSPICIOUS' ? 'Suspicious' : item.predicted_label === 'BENIGN' ? 'Benign' : 'Unclassified'}</option>)}
        </select>
      </label>
      <AnimatePresence mode="wait" initial={false}>
        <motion.div key={session.session_id} className="viewer-summary-body" initial={animate ? { opacity: 0, y: 6 } : false} animate={{ opacity: 1, y: 0 }} exit={animate ? { opacity: 0 } : undefined} transition={{ duration: animate ? .2 : 0 }}>
          <div className={'viewer-summary-class ' + classification.tone}><ShieldAlert size={24} aria-hidden="true" /><div><h3>{classification.title}</h3><p>{classification.detail}</p></div></div>
          <div className="viewer-summary-evidence">
            <article><h3><Activity size={17} /> What was recorded?</h3><p>{count(session.login_attempts)} login attempts · {count(session.commands_count)} commands · {count(session.downloads_count)} downloads.</p><p>{session.status === 'active' ? 'The session is marked active.' : 'The session is marked closed.'}</p></article>
            <article><h3><Eye size={17} /> What should be reviewed?</h3>{signals.length ? <ul>{signals.map(signal => <li key={signal}>{signal}</li>)}</ul> : <p>None of the three displayed behavior flags were reported. Other model inputs may still be relevant.</p>}<p>{matching.length ? count(matching.length) + ' matching alert(s) in the loaded alert records.' : 'No matching alert in the loaded alert records.'}</p></article>
          </div>
          <p className="viewer-hint">Observed indicators are not a causal explanation of the model decision. Counts cover this recorded session; alerts are limited to the records currently loaded.</p>
        </motion.div>
      </AnimatePresence>
    </section>
  );
}
