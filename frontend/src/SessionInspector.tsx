import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { explainSessionCorrelation, fetchSessionCorrelation, fetchSessionDetail } from './api';
import { ModelScore } from './SessionQueue';
import { SessionReplay } from './SessionReplay';
import { AttackMappingPanel } from './AttackMappingPanel';
import { CopyButton, SeverityBadge } from './TablePrimitives';
import { DETAIL_LIMIT, mergeEvents, sessionStatus, workspaceTime } from './sessionTelemetry';
import { mlLabelToBadge, sanitizeTelemetryText as clean } from './tableUtils';
import type { HistoricalCorrelationData, LiveEvent, SessionDetail } from './types';
import './TechnicalWorkspace.css';
import './Investigation.css';

export interface Inspection {
  id: string;
  event?: LiveEvent;
}

interface InspectorProps {
  demo: boolean;
  target: Inspection;
  onClose: () => void;
}

// Keep the inspected snapshot independent of the workspace and AI review selection.
export function SessionInspector({ demo, target, onClose }: InspectorProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [failed, setFailed] = useState(false);

  useLayoutEffect(() => {
    const panel = dialog.current!;
    panel.showModal();
    return () => panel.close();
  }, []);

  useEffect(() => {
    let current = true;
    async function load() {
      try {
        const result: SessionDetail = await fetchSessionDetail(target.id);
        if (result.session.session_id !== target.id || !Array.isArray(result.events)) {
          throw new Error('Invalid session detail');
        }
        if (current) setDetail(result);
      } catch {
        if (current) setFailed(true);
      }
    }
    void load();
    return () => { current = false; };
  }, [target.id, attempt]);

  return (
    <dialog ref={dialog} className="inv-drawer" aria-labelledby="inv-heading"
      onCancel={onClose} onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="inv-sheet">
        <header>
          <div>
            <h2 id="inv-heading">Session evidence</h2>
            <span className="soc-cell-inline mono">{clean(target.id)}
              <CopyButton value={target.id} label="session ID" />
            </span>
          </div>
          <button type="button" className="inv-close" aria-label="Close inspector" onClick={onClose}>
            <X size={18} />
          </button>
        </header>
        <div className="inv-body">
          {failed ? (
            <div role="alert">
              <p>Couldn’t load this session. It may no longer be available.</p>
              <button type="button" className="viewer-button"
                onClick={() => { setFailed(false); setAttempt(n => n + 1); }}>Retry</button>
            </div>
          ) : detail ? (
            <Evidence demo={demo} detail={detail} origin={target.event} />
          ) : <p role="status">Loading session evidence…</p>}
        </div>
      </div>
    </dialog>
  );
}

function Evidence({ demo, detail, origin }: { demo: boolean; detail: SessionDetail; origin?: LiveEvent }) {
  const { session, client_metadata: clientMeta, attack_mapping: mapping } = detail;
  const [rows] = useState(() => mergeEvents(session.session_id, detail.events, origin ? [origin] : []));
  const [selectedId, setSelectedId] = useState<number | undefined>(origin?.id);
  const [jump, setJump] = useState(() => origin ? { id: origin.id } : null);
  const selected = useRef<HTMLLIElement>(null);
  const timeline = useRef<HTMLElement>(null);
  const inSnapshot = rows.some(row => row.id === selectedId);
  const missing = selectedId !== undefined && !inSnapshot;
  const status = sessionStatus(session);

  useLayoutEffect(() => {
    // Only a deep link should move focus. Playback must leave the controls usable.
    if (!jump) return;
    const destination = selected.current ?? timeline.current;
    destination?.scrollIntoView({ block: 'center', behavior: 'instant' });
    destination?.focus({ preventScroll: true });
  }, [jump]);

  return (
    <>
      <div className="inv-tags">
        <SeverityBadge label={status} variant={status === 'active' ? 'active' : 'neutral'} />
        <span>{demo ? 'Scripted label' : 'ML label'}</span>
        <SeverityBadge label={session.predicted_label || 'Unclassified'} variant={mlLabelToBadge(session.predicted_label)} />
        {session.ml_review_required === 1 && <SeverityBadge label="Review required" variant="medium" />}
      </div>
      <dl className="inv-facts">
        <div><dt>Source IP / port</dt><dd>{clean(session.source_ip)} · {session.source_port ?? '—'}</dd></div>
        <div><dt>Protocol / sensor</dt><dd>{clean(session.protocol)} · {clean(session.sensor)}</dd></div>
        <div><dt>Started</dt><dd>{workspaceTime(session.start_time)}</dd></div>
        <div><dt>Duration</dt><dd>{session.duration_sec?.toFixed(2) ?? '—'} s</dd></div>
        <div><dt>Login attempts / commands</dt><dd>{session.login_attempts} / {session.commands_count}</dd></div>
        <div><dt>Uncalibrated class score</dt><dd><ModelScore value={session.ml_score} /></dd></div>
        {clientMeta?.client_version && (
          <div><dt>SSH client</dt><dd className="mono">{clean(clientMeta.client_version)}</dd></div>
        )}
        {clientMeta?.hassh && (
          <div><dt>HASSH fingerprint</dt><dd className="mono">{clean(clientMeta.hassh)}</dd></div>
        )}
        {clientMeta && (clientMeta.file_downloads > 0 || clientMeta.file_download_failures > 0 || clientMeta.file_uploads > 0) && (
          <div>
            <dt>File interactions</dt>
            <dd className="mono">
              {clientMeta.file_downloads} dl · {clientMeta.file_uploads} ul · {clientMeta.file_download_failures} failed dl
            </dd>
          </div>
        )}
      </dl>
      {session.ml_review_required === 1 && <p className="inv-warning">{clean(session.ml_review_reasons, 'Review evidence manually.')}</p>}
      <section ref={timeline} tabIndex={-1} aria-label="Session timeline">
        <SessionReplay key={jump?.id} events={rows} selectedId={selectedId} onSelectEvent={setSelectedId} />
        <h3>Event timeline <span>{rows.length} loaded</span></h3>
        {detail.events.length >= DETAIL_LIMIT && <p>Only part of the session may be shown.</p>}
        {missing && <p className="inv-warning" role="status">Event #{selectedId} is outside the loaded records.</p>}
        {!rows.length ? <p>No events recorded for this session.</p> : (
          <ol className="inv-timeline" tabIndex={0} aria-label="Recorded events">
            {rows.map(row => {
              const active = selectedId === row.id;
              return (
                <li key={row.id} ref={active ? selected : null} tabIndex={-1} aria-current={active || undefined}>
                  <span>#{row.id}</span>
                  <div><strong>{clean(row.event_type)}</strong>
                    <small>{workspaceTime(row.timestamp)} · {clean(row.sensor)} · Port {row.source_port ?? '—'}</small>
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </section>
      <AttackMappingPanel mapping={mapping?.review && mapping.review.session !== session.session_id ? undefined : mapping}
        onSelectEvidence={id => { setSelectedId(id); setJump({ id }); }} activeEvidenceId={selectedId} />
      {!demo && <HistoricalIntelligence sessionId={session.session_id} />}
    </>
  );
}

function HistoricalIntelligence({ sessionId }: { sessionId: string }) {
  const [corr, setCorr] = useState<HistoricalCorrelationData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [aiState, setAiState] = useState<{ status: string; explanation: string | null }>({ status: '', explanation: null });

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(false);
    fetchSessionCorrelation(sessionId)
      .then((res: HistoricalCorrelationData) => { if (active) setCorr(res); })
      .catch(() => { if (active) setError(true); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [sessionId]);

  const handleExplain = async () => {
    setAiState({ status: 'loading', explanation: null });
    try {
      const res = await explainSessionCorrelation(sessionId);
      setAiState({ status: res.status || 'unavailable', explanation: res.explanation || null });
    } catch {
      setAiState({ status: 'unavailable', explanation: null });
    }
  };

  return (
    <section aria-label="Historical Intelligence" style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--ds-border, #252D38)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 6 }}>
        <h3 style={{ margin: 0, fontSize: '0.85rem' }}>Historical Intelligence</h3>
        {corr?.status === 'ok' && corr.similar_sessions.length > 0 && (
          <button type="button" className="viewer-button" disabled={aiState.status === 'loading'} onClick={() => void handleExplain()}>
            {aiState.status === 'loading' ? 'Explaining…' : 'Explain with AI'}
          </button>
        )}
      </div>
      {loading ? (
        <p role="status" style={{ fontSize: 12, color: 'var(--ds-text-muted)' }}>Analyzing historical behavioral similarity…</p>
      ) : error ? (
        <p role="alert" style={{ fontSize: 12, color: 'var(--ds-warning)' }}>Historical correlation unavailable.</p>
      ) : !corr || corr.status === 'insufficient_evidence' ? (
        <p style={{ fontSize: 12, color: 'var(--ds-text-muted)' }}>{corr?.disclaimer || 'Insufficient behavioral evidence.'}</p>
      ) : corr.similar_sessions.length === 0 ? (
        <p style={{ fontSize: 12, color: 'var(--ds-text-muted)' }}>No similar historical sessions recorded.</p>
      ) : (
        <>
          <p style={{ fontSize: 11.5, color: 'var(--ds-text-muted)', marginBottom: 8 }}>{corr.disclaimer}</p>
          {aiState.explanation && (
            <div className="inv-warning" style={{ marginBottom: 8, whiteSpace: 'pre-wrap' }}>{clean(aiState.explanation)}</div>
          )}
          {aiState.status && aiState.status !== 'ok' && aiState.status !== 'loading' && (
            <p style={{ fontSize: 11.5, color: 'var(--ds-text-muted)' }}>Local AI explanation {aiState.status}; deterministic similarity shown below.</p>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {corr.similar_sessions.map((item) => (
              <details key={item.session_id} className="tw-finding">
                <summary>
                  <div className="tw-finding-top">
                    <span className="tw-finding-id">{clean(item.session_id)}</span>
                    <SeverityBadge label={`${item.similarity_score}/100`} variant={item.similarity_score >= 75 ? 'high' : item.similarity_score >= 45 ? 'medium' : 'neutral'} />
                  </div>
                  <span style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>{workspaceTime(item.start_time)} · {item.alerts.length} alerts</span>
                </summary>
                <div className="tw-finding-body">
                  {item.matching_features.length > 0 && <div><strong>Matching:</strong> {item.matching_features.join('; ')}</div>}
                  {item.differences.length > 0 && <div><strong>Differences:</strong> {item.differences.join('; ')}</div>}
                  {item.evidence_ids.length > 0 && <div className="mono">Evidence IDs: {item.evidence_ids.map(id => `#${id}`).join(', ')}</div>}
                </div>
              </details>
            ))}
          </div>
        </>
      )}
    </section>
  );
}
