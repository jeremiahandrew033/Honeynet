import { useEffect, useRef, useState } from 'react';
import { readLocalReview, startLocalReview, type LocalReviewResult } from './api';
import type { AttackMapping } from './types';
import { reviewBreakdown, nextCheck } from './reviewEvidence';
import './ReviewEvidence.css';

const messages: Record<string, string> = {
  running: 'Local AI review in progress…',
  unavailable: 'Local AI unavailable. Rule findings remain available.',
  rejected: 'Review failed evidence validation. Rule findings retained.',
  abstained: 'The model selected no candidates. The rule findings still need human review.',
  validated: 'Rules supplied the evidence. An AI selection does not confirm a compromise.',
  skipped_no_supported_candidates: 'No eligible evidence for AI review.',
  busy: 'Local review is busy. Try again shortly.',
  changed: 'Session evidence changed. Reopen the session to refresh.',
  interrupted: 'Review status unavailable. Rule findings retained.',
};

const aiStatusLabels: Record<string, { label: string; tone: string }> = {
  running: { label: 'In progress', tone: 'running' },
  validated: { label: 'Review complete', tone: 'validated' },
  rejected: { label: 'Rejected', tone: 'rejected' },
  abstained: { label: 'Abstained', tone: '' },
  unavailable: { label: 'Unavailable', tone: 'unavailable' },
  busy: { label: 'Busy', tone: 'unavailable' },
  changed: { label: 'Stale evidence', tone: 'rejected' },
  interrupted: { label: 'Interrupted', tone: 'unavailable' },
  skipped_no_supported_candidates: { label: 'Skipped', tone: '' },
};

export interface AttackMappingPanelProps {
  mapping?: AttackMapping;
  onSelectEvidence?: (rawEventId: number) => void;
  activeEvidenceId?: number | null;
}

export function AttackMappingPanel({
  mapping,
  onSelectEvidence,
  activeEvidenceId,
}: AttackMappingPanelProps) {
  return (
    <SessionMapping
      key={JSON.stringify([mapping?.review?.session, mapping?.review?.revision])}
      mapping={mapping}
      onSelectEvidence={onSelectEvidence}
      activeEvidenceId={activeEvidenceId}
    />
  );
}

function SessionMapping({
  mapping,
  onSelectEvidence,
  activeEvidenceId,
}: AttackMappingPanelProps) {
  const [job, setJob] = useState('');
  const [state, setState] = useState('');
  const [result, setResult] = useState<LocalReviewResult | null>(null);
  const panel = useRef<HTMLElement>(null);
  const review = mapping?.review;
  const breakdown = reviewBreakdown(mapping?.candidates ?? [], result);

  function showFinding(id: string) {
    const finding = Array.from(panel.current?.querySelectorAll('details') ?? [])
      .find(item => item.dataset.technique === id);
    if (!finding) return;
    finding.open = true;
    finding.querySelector('summary')?.focus({ preventScroll: true });
    finding.scrollIntoView({ block: 'center' });
  }

  function group(label: string, ids: string[]) {
    if (!ids.length) return null;
    return <div className="review-group">
      <span>{label}</span>
      {ids.map(id => <button key={id} type="button" className="tw-evidence-chip"
        aria-label={`Show finding ${id} · ${label}`} onClick={() => showFinding(id)}>{id}</button>)}
    </div>;
  }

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
        setResult(result);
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
    setResult(null);
    setJob('');
    try {
      setJob((await startLocalReview(review.session, review.revision)).job);
    } catch (error) {
      const message = String(error);
      setState(message.includes('429') ? 'busy' : message.includes('409') ? 'changed' : 'interrupted');
    }
  }

  const aiBadge = state
    ? aiStatusLabels[state]
    : review
      ? review.enabled
        ? { label: 'Not yet analyzed', tone: '' }
        : { label: 'AI disabled', tone: '' }
      : null;

  return (
    <section ref={panel} aria-label="MITRE ATT&CK candidates" className="tw-attack-panel">
      <div className="tw-attack-head">
        <h3 className="tw-section-label" style={{ margin: 0 }}>Rule findings · MITRE ATT&amp;CK</h3>
      </div>

      {!mapping ? (
        <p style={{ margin: 0, fontSize: 12, color: 'var(--ds-text-muted, #7C8DA3)' }}>
          Technique mapping unavailable.
        </p>
      ) : (
        <>
          <p style={{ margin: 0, fontSize: 11.5, lineHeight: 1.45, color: 'var(--ds-text-muted, #7C8DA3)' }}>
            {mapping.disclaimer}
          </p>
          {mapping.sample_truncated && (
            <p className="tw-review-warning" style={{ margin: 0 }}>
              Only a sample of retained events was analyzed.
            </p>
          )}
          {mapping.candidates.length === 0 ? (
            <p style={{ margin: 0, fontSize: 12, color: 'var(--ds-text-secondary, #94A3B8)' }}>
              No supported technique candidates in retained events.
              {review?.enabled && ' Local AI only reviews rule findings. A connection and disconnect alone do not qualify.'}
            </p>
          ) : (
            mapping.candidates.map((candidate) => {
              const id = candidate.technique_id;
              const aiPicked = breakdown.selected.includes(id);
              return (
                <details key={candidate.technique_id} data-technique={id} className="tw-finding">
                  <summary>
                    <div className="tw-finding-top">
                      <span className="tw-finding-id">{candidate.technique_id}</span>
                      <span className="tw-finding-tactic">{candidate.tactic}</span>
                    </div>
                    <strong style={{ color: 'var(--ds-text-primary, #F1F5F9)', fontWeight: 500 }}>
                      {candidate.technique_name}
                    </strong>
                    <span style={{ fontSize: 11, color: aiPicked ? '#86EFAC' : 'var(--ds-text-muted, #7C8DA3)' }}>
                      Rule supported{aiPicked ? ' · Selected by local AI'
                        : breakdown.unselected.includes(id) ? ' · AI did not select'
                        : breakdown.excluded.includes(id) ? ' · Outside the AI sample' : ''}
                    </span>
                  </summary>
                  <div className="tw-finding-body">
                    <p style={{ margin: 0 }}>{candidate.rationale}</p>
                    {nextCheck[id] && <p style={{ margin: 0 }}><strong>Analyst check</strong> · {nextCheck[id]}</p>}
                    <div>
                      <div style={{ marginBottom: 4, fontSize: 11, color: 'var(--ds-text-muted, #7C8DA3)' }}>
                        Supporting evidence ({candidate.evidence.length})
                      </div>
                      <div className="tw-evidence-chips">
                        {candidate.evidence.map((event) => {
                          const label = `#${event.raw_event_id} ${event.event_type}${event.feature ? ' · ' + event.feature.replaceAll('_', ' ') : ''}`;
                          if (onSelectEvidence) {
                            return (
                              <button
                                key={`${candidate.technique_id}-${event.raw_event_id}`}
                                type="button"
                                className={`tw-evidence-chip ${activeEvidenceId === event.raw_event_id ? 'active' : ''}`}
                                onClick={() => onSelectEvidence(event.raw_event_id)}
                                title={`Jump to event #${event.raw_event_id} in terminal`}
                              >
                                {label}
                              </button>
                            );
                          }
                          return (
                            <span
                              key={`${candidate.technique_id}-${event.raw_event_id}`}
                              className="tw-evidence-chip"
                              style={{ cursor: 'default' }}
                            >
                              {label}
                            </span>
                          );
                        })}
                      </div>
                      {candidate.evidence_sample_truncated && (
                        <small style={{ display: 'block', marginTop: 4, color: 'var(--ds-text-muted, #7C8DA3)' }}>
                          Additional matching events exist in retained telemetry.
                        </small>
                      )}
                    </div>
                  </div>
                </details>
              );
            })
          )}

          {review && mapping.candidates.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 2 }}>
              <div className="tw-attack-head intel-review">
                <h3 className="tw-section-label">Local AI review</h3>
                {aiBadge && <span className={`tw-ai-status ${aiBadge.tone}`}>{aiBadge.label}</span>}
              </div>
              {breakdown.complete && <div className="review-breakdown">
                <div className="tw-attack-head">
                  <strong>AI selected {breakdown.selected.length} of {breakdown.selected.length + breakdown.unselected.length} offered findings</strong>
                  {result?.model_ms != null && <span className="mono">{(result.model_ms / 1000).toFixed(1)} s</span>}
                </div>
                {group('Selected', breakdown.selected)}
                {group('Not selected', breakdown.unselected)}
                {group('Outside the sample', breakdown.excluded)}
              </div>}
              {review.enabled && !state && <small className="intel-muted">
                The model receives event categories and rule options. Raw commands, IPs and credentials stay out of the request.
              </small>}
              {review.enabled ? (
                <button
                  className="tw-icon-btn"
                  type="button"
                  disabled={state === 'running'}
                  onClick={start}
                  style={{ alignSelf: 'flex-start' }}
                >
                  {state === 'running' ? 'Reviewing…' : 'Review with local AI'}
                </button>
              ) : (
                <small style={{ color: 'var(--ds-text-muted, #7C8DA3)' }}>Local AI review disabled</small>
              )}
              {state && messages[state] && (
                <div role="status" style={{ fontSize: 11.5, color: 'var(--ds-text-secondary, #94A3B8)' }}>
                  {messages[state]}
                </div>
              )}
            </div>
          )}

          <small className="mono" style={{ fontSize: 11, color: 'var(--ds-text-muted, #7C8DA3)' }}>
            Ruleset: {mapping.ruleset_version}
          </small>
        </>
      )}
    </section>
  );
}
