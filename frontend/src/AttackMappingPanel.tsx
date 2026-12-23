import type { AttackMapping } from './types';

/** Renders only server-derived candidate mapping, not a threat attribution. */
export function AttackMappingPanel({ mapping }: { mapping?: AttackMapping }) {
  return (
    <section aria-label="MITRE ATT&CK candidates" style={{ marginBlock: 12, overflowWrap: 'anywhere' }}>
      <h3 style={{ fontSize: '0.85rem', marginBottom: 6 }}>MITRE ATT&amp;CK candidates</h3>
      {!mapping ? <p>Technique mapping unavailable.</p> : <>
        <p style={{ fontSize: '0.75rem', opacity: 0.85 }}>{mapping.disclaimer}</p>
        {mapping.candidates.length === 0 ? <p>No supported technique candidates in retained events.</p> :
          mapping.candidates.map(candidate => <details key={candidate.technique_id} style={{ marginBlock: 6 }}>
            <summary style={{ cursor: 'pointer' }}>
              <strong>{candidate.technique_id}</strong> · {candidate.technique_name} — {candidate.tactic}
            </summary>
            <p>{candidate.rationale}</p>
            <p className="mono" style={{ fontSize: '0.75rem' }}>Evidence: {candidate.evidence.map(event => `#${event.raw_event_id} (${event.event_type})`).join(', ')}
              {candidate.evidence_sample_truncated ? ' · Additional matching events exist' : ''}</p>
          </details>)}
        <small>Ruleset: {mapping.ruleset_version}</small>
      </>}
    </section>
  );
}
