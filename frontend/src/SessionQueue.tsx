import { ChevronRight } from 'lucide-react';
import { workspaceTime } from './sessionTelemetry';
import { sanitizeTelemetryText as clean } from './tableUtils';
import { modelScore } from './threatAnalytics';
import type { SessionRecord } from './types';

export function ModelScore({ value }: { value: number | null }) {
  const score = modelScore(value);
  if (score === null) return <span className="intel-muted">Unscored</span>;
  return <span className="intel-score mono">
    <span className="intel-track" aria-hidden="true"><span style={{ width: (score * 100) + '%' }} /></span>
    {score.toFixed(4)}
  </span>;
}

interface Props {
  rows: SessionRecord[];
  onInspect: (id: string) => void;
}

export function SessionQueue({ rows, onInspect }: Props) {
  return <div className="intel-queue" role="group" aria-label="Matching sessions">
    {rows.map(s => (
      <button key={s.session_id} type="button" className="intel-row" onClick={() => onInspect(s.session_id)}>
        <span><strong className="mono">{clean(s.source_ip)}</strong><small>{clean(s.session_id)}</small></span>
        <span>{s.login_attempts} login attempts · {s.commands_count} commands · {s.downloads_count} downloads
          <small>{workspaceTime(s.start_time)} · {clean(s.protocol)}</small>
        </span>
        <span data-label={s.predicted_label}>
          <strong>{s.predicted_label ?? 'Unclassified'}</strong>
          {s.ml_review_required === 1 && <small className="signal-warn">Review required</small>}
        </span>
        <ModelScore value={s.ml_score} />
        <ChevronRight size={16} aria-hidden="true" />
      </button>
    ))}
  </div>;
}

export function SessionState({ loaded, failed }: { loaded: boolean; failed: boolean }) {
  return <p role="status" className="intel-empty">
    {failed ? 'Session data unavailable. Use Retry connection to sync again.'
      : loaded ? 'No sessions recorded yet. New sensor activity will appear here.'
      : 'Loading session activity…'}
  </p>;
}
