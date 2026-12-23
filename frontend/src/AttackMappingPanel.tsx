import { useEffect, useState } from 'react';
import { readLocalReview, startLocalReview } from './api';
import type { AttackMapping } from './types';

const messages: Record<string, string> = {
  running: 'Local AI review in progress…',
  unavailable: 'Local AI unavailable. Rule findings remain available.',
  rejected: 'Review failed evidence validation. Rule findings retained.',
  abstained: 'The model selected no candidates.',
  validated: 'Review complete. AI selections use evidence supplied by the rules.',
  skipped_no_supported_candidates: 'No eligible evidence for AI review.',
  busy: 'Local review is busy. Try again shortly.',
  changed: 'Session evidence changed. Reopen the session to refresh.',
  interrupted: 'Review status unavailable. Rule findings retained.',
};

export function AttackMappingPanel({ mapping }: { mapping?: AttackMapping }) {
  return <SessionMapping key={mapping?.review?.revision} mapping={mapping} />;
}

function SessionMapping({ mapping }: { mapping?: AttackMapping }) {
  const [job, setJob] = useState('');
  const [state, setState] = useState('');
  const [selected, setSelected] = useState<string[]>([]);
  const review = mapping?.review;

  useEffect(() => {
    if (!job) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    const deadline = Date.now() + 420000;
    async function poll() {
      try {
        const result = await readLocalReview(job);
        if (stopped) return;
        if (result.status === 'running' && Date.now() < deadline) {
          timer = setTimeout(poll, 1500);
          return;
        }
        setSelected(result.selected);
        setState(result.status === 'running' ? 'interrupted' : result.status);
      } catch {
        if (!stopped) setState('interrupted');
      }
    }
    void poll();
    return () => { stopped = true; clearTimeout(timer); };
  }, [job]);

  async function start() {
    if (!review?.enabled || state === 'running') return;
    setState('running');
    setSelected([]);
    setJob('');
    try {
      setJob((await startLocalReview(review.session, review.revision)).job);
    } catch (error) {
      const message = String(error);
      setState(message.includes('429') ? 'busy' : message.includes('409') ? 'changed' : 'interrupted');
    }
  }

  return (
    <section aria-label="MITRE ATT&CK candidates" style={{ marginBlock: 12, overflowWrap: 'anywhere' }}>
      <h3 style={{ fontSize: '0.85rem', marginBottom: 6 }}>MITRE ATT&amp;CK candidates</h3>
      {!mapping ? <p>Technique mapping unavailable.</p> : <>
        <p style={{ fontSize: '0.75rem', opacity: 0.85 }}>{mapping.disclaimer}</p>
        {mapping.sample_truncated && <p>Only a sample of retained events was analyzed.</p>}
        {mapping.candidates.length === 0 ? <p>No supported technique candidates in retained events.</p> :
          mapping.candidates.map(candidate => <details key={candidate.technique_id} style={{ marginBlock: 6 }}>
            <summary style={{ cursor: 'pointer' }}>
              <strong>{candidate.technique_id}</strong> · {candidate.technique_name} — {candidate.tactic}
              <small style={{ display: 'block' }}>{selected.includes(candidate.technique_id) ? 'Rule supported · Selected by local AI' : 'Rule supported'}</small>
            </summary>
            <p>{candidate.rationale}</p>
            <p className="mono" style={{ fontSize: '0.75rem' }}>Evidence: {candidate.evidence.map(event =>
              `#${event.raw_event_id} (${event.event_type}${event.feature ? ' · ' + event.feature.replaceAll('_', ' ') : ''})`).join(', ')}
              {candidate.evidence_sample_truncated ? ' · Additional matching events exist' : ''}</p>
          </details>)}
        {review && mapping.candidates.length > 0 && <div style={{ marginBlock: 10 }}>
          {review.enabled ? <button className="soc-btn-refresh" type="button" disabled={state === 'running'} onClick={start}>
            Review with local AI
          </button> : <small>Local AI review disabled</small>}
          <div role="status">{messages[state]}</div>
        </div>}
        <small>Ruleset: {mapping.ruleset_version}</small>
      </>}
    </section>
  );
}
