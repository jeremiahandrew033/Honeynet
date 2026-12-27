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
  selectedId?: string | null;
  onSelectForAnalysis?: (id: string) => void;
}

export function SessionQueue({ rows, onInspect, selectedId, onSelectForAnalysis }: Props) {
  return <div className="intel-queue" role="group" aria-label="Matching sessions">
    {rows.map(s => {
      const isSelected = selectedId === s.session_id;
      return (
        <div
          key={s.session_id}
          className="intel-row"
          style={isSelected ? { backgroundColor: 'rgba(22, 47, 67, 0.72)', borderLeft: '2px solid var(--intel-blue, #65c5ff)' } : undefined}
        >
          <button
            type="button"
            onClick={() => onInspect(s.session_id)}
            style={{
              appearance: 'none',
              background: 'transparent',
              border: 'none',
              color: 'inherit',
              font: 'inherit',
              textAlign: 'left',
              cursor: 'pointer',
              padding: 0,
              minWidth: 0,
            }}
          >
            <strong className="mono">{clean(s.source_ip)}</strong>
            <small>{clean(s.session_id)}</small>
          </button>
          <span>Login attempts {s.login_attempts} · Commands {s.commands_count} · Downloads {s.downloads_count}
            <small>{workspaceTime(s.start_time)} · {clean(s.protocol)}</small>
          </span>
          <span data-label={s.predicted_label}>
            <strong>{s.predicted_label ?? 'Unclassified'}</strong>
            {s.ml_review_required === 1 && <small className="signal-warn">Review required</small>}
          </span>
          <ModelScore value={s.ml_score} />
          {onSelectForAnalysis ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="viewer-button"
                style={{ padding: '3px 8px', fontSize: 11 }}
                aria-pressed={isSelected}
                onClick={() => onSelectForAnalysis(s.session_id)}
              >
                {isSelected ? 'Analyzing' : 'Analyze'}
              </button>
              <button
                type="button"
                className="viewer-button"
                style={{ padding: '3px 8px', fontSize: 11 }}
                aria-label={`Open session inspector for ${clean(s.session_id)}`}
                onClick={() => onInspect(s.session_id)}
              >
                Inspect
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => onInspect(s.session_id)}
              aria-label={`Inspect ${clean(s.session_id)}`}
              style={{ appearance: 'none', background: 'transparent', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0 }}
            >
              <ChevronRight size={16} aria-hidden="true" />
            </button>
          )}
        </div>
      );
    })}
  </div>;
}

export function SessionState({ loaded, failed }: { loaded: boolean; failed: boolean }) {
  return <p role="status" className="intel-empty">
    {failed ? 'Session data unavailable. Use Retry connection to sync again.'
      : loaded ? 'No sessions recorded yet. New sensor activity will appear here.'
      : 'Loading session activity…'}
  </p>;
}
