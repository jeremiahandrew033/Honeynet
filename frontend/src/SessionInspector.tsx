import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { fetchSessionDetail } from './api';
import { ModelScore } from './SessionQueue';
import { AttackMappingPanel } from './AttackMappingPanel';
import { CopyButton, SeverityBadge } from './TablePrimitives';
import { DETAIL_LIMIT, mergeEvents, sessionStatus, workspaceTime } from './sessionTelemetry';
import { mlLabelToBadge, sanitizeTelemetryText as clean } from './tableUtils';
import type { LiveEvent, SessionDetail } from './types';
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
  const { session, attack_mapping: mapping } = detail;
  const [rows] = useState(() => mergeEvents(session.session_id, detail.events, origin ? [origin] : []));
  const [selection, setSelection] = useState(() => origin ? { id: origin.id } : null);
  const selected = useRef<HTMLLIElement>(null);
  const timeline = useRef<HTMLElement>(null);
  const inSnapshot = rows.some(row => row.id === selection?.id);
  const missing = selection && !inSnapshot;
  const status = sessionStatus(session);

  useLayoutEffect(() => {
    if (!selection) return;
    const destination = selected.current ?? timeline.current;
    destination?.scrollIntoView({ block: 'center', behavior: 'instant' });
    destination?.focus({ preventScroll: true });
  }, [selection]);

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
      </dl>
      {session.ml_review_required === 1 && <p className="inv-warning">{clean(session.ml_review_reasons, 'Review evidence manually.')}</p>}
      <section ref={timeline} tabIndex={-1} aria-label="Session timeline">
        <h3>Event timeline <span>{rows.length} loaded</span></h3>
        {detail.events.length >= DETAIL_LIMIT && <p>Only part of the session may be shown.</p>}
        {missing && <p className="inv-warning" role="status">Event #{selection.id} is outside the loaded records.</p>}
        {!rows.length ? <p>No events recorded for this session.</p> : (
          <ol className="inv-timeline" tabIndex={0} aria-label="Recorded events">
            {rows.map(row => {
              const active = selection?.id === row.id;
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
        onSelectEvidence={id => setSelection({ id })} activeEvidenceId={selection?.id} />
    </>
  );
}
