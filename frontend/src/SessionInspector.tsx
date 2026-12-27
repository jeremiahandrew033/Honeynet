import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { explainSessionCorrelation, fetchSessionCorrelation, fetchSessionDetail, fetchSessionEventsPage } from './api';
import { ModelScore } from './SessionQueue';
import { SessionReplay } from './SessionReplay';
import { AttackMappingPanel } from './AttackMappingPanel';
import { CopyButton, SeverityBadge } from './TablePrimitives';
import { DETAIL_LIMIT, mergeEvents, sessionStatus, workspaceTime } from './sessionTelemetry';
import { mlLabelToBadge, sanitizeTelemetryText as clean } from './tableUtils';
import type { HistoricalCorrelationData, HistoricalSimilarSession, LiveEvent, SessionDetail } from './types';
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
  onSwitchSession?: (sessionId: string) => void;
}

// Keep the inspected snapshot independent of the workspace and AI review selection.
export function SessionInspector({ demo, target, onClose, onSwitchSession }: InspectorProps) {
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
            <Evidence demo={demo} detail={detail} origin={target.event} onSwitchSession={onSwitchSession} />
          ) : <p role="status">Loading session evidence…</p>}
        </div>
      </div>
    </dialog>
  );
}

const MAX_WINDOW_EVENTS = 1000;

const STAGE_LABELS: Record<string, string> = {
  'cowrie.session.connect': 'Connection established',
  'cowrie.client.version': 'SSH client identification',
  'cowrie.client.kex': 'SSH key exchange',
  'cowrie.login.failed': 'Authentication failed',
  'cowrie.login.success': 'Authentication succeeded',
  'cowrie.session.params': 'Session opened',
  'cowrie.command.input': 'Command recorded',
  'cowrie.command.failed': 'Command failed',
  'cowrie.session.file_download': 'File download',
  'cowrie.session.file_upload': 'File upload',
  'cowrie.session.closed': 'Session closed',
};

function describeStage(eventType: string): string {
  return STAGE_LABELS[eventType] ?? clean(eventType);
}

function stageTone(eventType: string): string {
  if (eventType.includes('failed') || eventType.includes('file_')) return 'var(--ds-warning)';
  if (eventType.startsWith('cowrie.command.')) return 'var(--ds-critical)';
  if (eventType === 'cowrie.login.success') return 'var(--ds-success)';
  return 'var(--ds-info)';
}

function formatInspectorReview(raw: string | null | undefined): string {
  if (!raw) return 'Manual review flagged by classification policy.';
  if (raw.toLowerCase().includes('outside_training_range')) {
    return "This session contains characteristics outside the model's training range. Its classification may be less reliable.";
  }
  return 'Review evidence manually before acting on this classification.';
}

function Evidence({
  demo,
  detail,
  origin,
  onSwitchSession,
}: {
  demo: boolean;
  detail: SessionDetail;
  origin?: LiveEvent;
  onSwitchSession?: (sessionId: string) => void;
}) {
  const { session, client_metadata: clientMeta, attack_mapping: mapping } = detail;
  const [windowStartOffset, setWindowStartOffset] = useState<number>(0);
  const [pagedSnapshot, setPagedSnapshot] = useState<LiveEvent[]>(() => detail.events);
  const [nextOffset, setNextOffset] = useState<number>(() => detail.events.length);
  const [totalEvents, setTotalEvents] = useState<number>(() => detail.total_events ?? detail.events.length);
  const [hasMore, setHasMore] = useState<boolean>(() => detail.has_more ?? detail.events.length >= DETAIL_LIMIT);
  const [loadingMore, setLoadingMore] = useState<boolean>(false);
  const [pageError, setPageError] = useState<string>('');
  const rows = mergeEvents(session.session_id, pagedSnapshot, origin ? [origin] : []);
  const [selectedId, setSelectedId] = useState<number | undefined>(origin?.id);
  const [jump, setJump] = useState(() => origin ? { id: origin.id } : null);
  const [activeTab, setActiveTab] = useState<'timeline' | 'commands' | 'files' | 'mitre' | 'related'>('timeline');
  const selected = useRef<HTMLLIElement>(null);
  const timeline = useRef<HTMLElement>(null);
  const inSnapshot = rows.some(row => row.id === selectedId);
  const missing = selectedId !== undefined && !inSnapshot;
  const status = sessionStatus(session);
  const commandRows = rows.filter((r) => r.event_type.startsWith('cowrie.command.'));
  const fileRows = rows.filter((r) => /file_download|file_upload/i.test(r.event_type));

  const loadMoreEvents = async (fillCurrentWindow = false) => {
    if (loadingMore || !hasMore || pagedSnapshot.length >= MAX_WINDOW_EVENTS) return;
    setLoadingMore(true);
    setPageError('');
    try {
      let curOffset = nextOffset;
      let curHasMore: boolean = hasMore;
      let accumulated = [...pagedSnapshot];
      let latestTotal = totalEvents;
      const maxBatches = fillCurrentWindow ? Math.ceil((MAX_WINDOW_EVENTS - accumulated.length) / DETAIL_LIMIT) : 1;
      for (let b = 0; b < maxBatches && curHasMore && accumulated.length < MAX_WINDOW_EVENTS; b += 1) {
        const page = await fetchSessionEventsPage(session.session_id, DETAIL_LIMIT, curOffset);
        const incoming: LiveEvent[] = Array.isArray(page.events) ? page.events : [];
        if (!incoming.length) {
          curHasMore = false;
          break;
        }
        accumulated = [...accumulated, ...incoming];
        curOffset += incoming.length;
        latestTotal = typeof page.total_events === 'number' ? page.total_events : latestTotal;
        curHasMore = Boolean(page.has_more);
      }
      setPagedSnapshot(accumulated);
      setNextOffset(curOffset);
      setTotalEvents(latestTotal);
      setHasMore(curHasMore);
    } catch {
      setPageError('Could not load additional session events.');
    } finally {
      setLoadingMore(false);
    }
  };

  const loadWindowAt = async (targetOffset: number) => {
    if (loadingMore || targetOffset < 0) return;
    setLoadingMore(true);
    setPageError('');
    try {
      const page = await fetchSessionEventsPage(session.session_id, DETAIL_LIMIT, targetOffset);
      const incoming: LiveEvent[] = Array.isArray(page.events) ? page.events : [];
      const latestTotal = typeof page.total_events === 'number' ? page.total_events : totalEvents;
      setWindowStartOffset(targetOffset);
      setPagedSnapshot(incoming);
      setNextOffset(targetOffset + incoming.length);
      setTotalEvents(latestTotal);
      setHasMore(Boolean(page.has_more));
    } catch {
      setPageError('Could not load the requested event window.');
    } finally {
      setLoadingMore(false);
    }
  };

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
      {session.ml_review_required === 1 && (
        <div className="inv-warning" role="status">
          <div>{formatInspectorReview(session.ml_review_reasons)}</div>
          {session.ml_review_reasons && (
            <details style={{ marginTop: 4, fontSize: 12 }}>
              <summary style={{ cursor: 'pointer', color: 'var(--ds-accent-hover)' }}>Technical reason</summary>
              <pre style={{ margin: '4px 0 0', whiteSpace: 'pre-wrap' }}>{clean(session.ml_review_reasons)}</pre>
            </details>
          )}
        </div>
      )}

      <div className="soc-seg-group" role="tablist" aria-label="Investigation sections" style={{ flexWrap: 'wrap' }}>
        {([
          ['timeline', 'Timeline & Replay'],
          ['commands', `Command Evidence (${commandRows.length})`],
          ['files', `File Activity (${fileRows.length})`],
          ['mitre', 'MITRE ATT&CK'],
          ...(!demo ? [['related', 'Related Sessions']] : []),
        ] as const).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={activeTab === key}
            className={`soc-seg-btn ${activeTab === key ? 'active' : ''}`}
            onClick={() => setActiveTab(key as typeof activeTab)}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === 'timeline' && (
      <section ref={timeline} tabIndex={-1} aria-label="Session timeline">
        <SessionReplay key={jump?.id} events={rows} selectedId={selectedId} onSelectEvent={setSelectedId} />
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <h3>
            Event timeline{' '}
            <span>
              {pagedSnapshot.length > 0
                ? `${windowStartOffset + 1}–${windowStartOffset + pagedSnapshot.length} of ${Math.max(rows.length, totalEvents)}`
                : `0 of ${totalEvents}`}
            </span>
          </h3>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {windowStartOffset > 0 && (
              <button
                type="button"
                className="viewer-button"
                disabled={loadingMore}
                onClick={() => void loadWindowAt(Math.max(0, windowStartOffset - MAX_WINDOW_EVENTS))}
              >
                Previous window
              </button>
            )}
            {hasMore && pagedSnapshot.length < MAX_WINDOW_EVENTS && (
              <>
                <button type="button" className="viewer-button" disabled={loadingMore} onClick={() => void loadMoreEvents(false)}>
                  {loadingMore ? 'Loading…' : `Load next ${DETAIL_LIMIT}`}
                </button>
                {totalEvents - nextOffset > DETAIL_LIMIT && (
                  <button type="button" className="viewer-button" disabled={loadingMore} onClick={() => void loadMoreEvents(true)}>
                    Fill window ({MAX_WINDOW_EVENTS} max)
                  </button>
                )}
              </>
            )}
            {hasMore && pagedSnapshot.length >= MAX_WINDOW_EVENTS && (
              <button
                type="button"
                className="viewer-button"
                disabled={loadingMore}
                onClick={() => void loadWindowAt(nextOffset)}
              >
                Next window ({nextOffset + 1}–{Math.min(totalEvents, nextOffset + MAX_WINDOW_EVENTS)})
              </button>
            )}
          </div>
        </div>
        {(hasMore || windowStartOffset > 0) && (
          <p style={{ fontSize: 12, color: 'var(--ds-text-muted)' }}>
            Showing {windowStartOffset + 1}–{windowStartOffset + pagedSnapshot.length} of {totalEvents} recorded events (bounded to {MAX_WINDOW_EVENTS} events in browser memory per window).
          </p>
        )}
        {pageError && <p className="inv-warning" role="alert">{pageError}</p>}
        {missing && <p className="inv-warning" role="status">Event #{selectedId} is outside the loaded records.</p>}
        {!rows.length ? <p>No events recorded for this session.</p> : (
          <ol className="inv-timeline" tabIndex={0} aria-label="Recorded events">
            {rows.map(row => {
              const active = selectedId === row.id;
              return (
                <li key={row.id} ref={active ? selected : null} tabIndex={-1} aria-current={active || undefined}>
                  <span style={{ color: stageTone(row.event_type) }}>#{row.id}</span>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <strong>{describeStage(row.event_type)}</strong>{' '}
                    <span className="mono" style={{ fontSize: 11.5, color: 'var(--ds-text-muted)' }}>({clean(row.event_type)})</span>
                    <small style={{ display: 'block' }}>{workspaceTime(row.timestamp)} · {clean(row.sensor)} · Port {row.source_port ?? '—'}</small>
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </section>
      )}

      {activeTab === 'commands' && (
        <section aria-label="Command Evidence" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <p className="soc-dash-panel-sub">
            Observed command input events (read-only; command execution is never performed in the UI).
          </p>
          {commandRows.length === 0 ? (
            <p className="soc-dash-panel-sub">No command input events recorded in this session.</p>
          ) : (
            <ol className="inv-timeline" aria-label="Command events">
              {commandRows.map(row => (
                <li key={row.id}>
                  <span>#{row.id}</span>
                  <div>
                    <strong>{describeStage(row.event_type)}</strong>{' '}
                    <span className="mono" style={{ fontSize: 11.5, color: 'var(--ds-text-muted)' }}>({clean(row.event_type)})</span>
                    <small style={{ display: 'block' }}>{workspaceTime(row.timestamp)} · {clean(row.sensor)}</small>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>
      )}

      {activeTab === 'files' && (
        <section aria-label="File Activity" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <p className="soc-dash-panel-sub">
            Recorded file download/upload telemetry ({session.downloads_count} downloads).
          </p>
          {fileRows.length === 0 ? (
            <p className="soc-dash-panel-sub">No file interaction events recorded in this session.</p>
          ) : (
            <ol className="inv-timeline" aria-label="File transfer events">
              {fileRows.map(row => (
                <li key={row.id}>
                  <span>#{row.id}</span>
                  <div>
                    <strong>{describeStage(row.event_type)}</strong>
                    <small style={{ display: 'block' }}>{workspaceTime(row.timestamp)} · {clean(row.sensor)}</small>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>
      )}

      {activeTab === 'mitre' && (
        <AttackMappingPanel
          mapping={mapping?.review && mapping.review.session !== session.session_id ? undefined : mapping}
          onSelectEvidence={id => { setSelectedId(id); setJump({ id }); setActiveTab('timeline'); }}
          activeEvidenceId={selectedId}
        />
      )}

      {activeTab === 'related' && !demo && (
        <HistoricalIntelligence
          currentDetail={detail}
          sessionId={session.session_id}
          onSwitchSession={onSwitchSession}
        />
      )}
    </>
  );
}

function HistoricalIntelligence({
  currentDetail,
  sessionId,
  onSwitchSession,
}: {
  currentDetail: SessionDetail;
  sessionId: string;
  onSwitchSession?: (sessionId: string) => void;
}) {
  const [corr, setCorr] = useState<HistoricalCorrelationData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [aiState, setAiState] = useState<{ status: string; explanation: string | null }>({ status: '', explanation: null });
  const [compareTarget, setCompareTarget] = useState<HistoricalSimilarSession | null>(null);
  const [compareDetail, setCompareDetail] = useState<SessionDetail | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(false);
    setCompareTarget(null);
    setCompareDetail(null);
    fetchSessionCorrelation(sessionId)
      .then((res: HistoricalCorrelationData) => { if (active) setCorr(res); })
      .catch(() => { if (active) setError(true); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [sessionId]);

  const handleCompare = async (item: HistoricalSimilarSession) => {
    if (compareTarget?.session_id === item.session_id) {
      setCompareTarget(null);
      setCompareDetail(null);
      return;
    }
    setCompareTarget(item);
    setCompareDetail(null);
    setCompareLoading(true);
    try {
      const peer = await fetchSessionDetail(item.session_id);
      setCompareDetail(peer);
    } catch {
      setCompareDetail(null);
    } finally {
      setCompareLoading(false);
    }
  };

  const handleExplain = async () => {
    setAiState({ status: 'loading', explanation: null });
    try {
      const res = await explainSessionCorrelation(sessionId);
      setAiState({ status: res.status || 'unavailable', explanation: res.explanation || null });
    } catch {
      setAiState({ status: 'unavailable', explanation: null });
    }
  };

  const currentTechniques = (currentDetail.attack_mapping?.candidates ?? []).map((c) => c.technique_id);
  const peerTechniques = (compareDetail?.attack_mapping?.candidates ?? []).map((c) => c.technique_id);
  const sharedTechniques = currentTechniques.filter((t) => peerTechniques.includes(t));

  return (
    <section aria-label="Historical Intelligence" style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--ds-border, #252D38)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 6 }}>
        <h3 style={{ margin: 0, fontSize: '0.85rem' }}>Historical Intelligence &amp; Session Comparison</h3>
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
            {corr.similar_sessions.map((item) => {
              const isComparing = compareTarget?.session_id === item.session_id;
              return (
                <details key={item.session_id} className="tw-finding" open={isComparing || undefined}>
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
                    <div style={{ display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="viewer-button"
                        style={{ padding: '3px 8px', fontSize: 11 }}
                        aria-pressed={isComparing}
                        onClick={() => void handleCompare(item)}
                      >
                        {isComparing ? 'Hide comparison' : 'Compare side by side'}
                      </button>
                      {onSwitchSession && (
                        <button
                          type="button"
                          className="viewer-button"
                          style={{ padding: '3px 8px', fontSize: 11 }}
                          onClick={() => onSwitchSession(item.session_id)}
                        >
                          Open session {clean(item.session_id)}
                        </button>
                      )}
                    </div>
                  </div>
                </details>
              );
            })}
          </div>

          {compareTarget && (
            <div
              aria-label="Side-by-side session comparison"
              style={{
                marginTop: 12,
                padding: 12,
                borderRadius: 6,
                border: '1px solid var(--ds-border, #252D38)',
                background: 'var(--ds-surface-elevated, #111822)',
                fontSize: 12,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8, flexWrap: 'wrap', gap: 6 }}>
                <strong>Side-by-Side Behavioral Comparison ({compareTarget.similarity_score}/100 resemblance)</strong>
                <button type="button" className="viewer-button" style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => { setCompareTarget(null); setCompareDetail(null); }}>
                  Close comparison
                </button>
              </div>
              {compareLoading ? (
                <p role="status" style={{ color: 'var(--ds-text-muted)', margin: 0 }}>Loading historical session snapshot…</p>
              ) : !compareDetail ? (
                <p role="alert" style={{ color: 'var(--ds-warning)', margin: 0 }}>Unable to load peer session details.</p>
              ) : (
                <div style={{ display: 'grid', gap: 10 }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
                    <div style={{ padding: 8, borderRadius: 4, border: '1px solid var(--ds-border, #252D38)' }}>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>Current · <span className="mono">{clean(currentDetail.session.session_id)}</span></div>
                      <div>Started: <span className="mono">{workspaceTime(currentDetail.session.start_time)}</span></div>
                      <div>Duration: <span className="mono">{currentDetail.session.duration_sec?.toFixed(2) ?? '—'} s</span></div>
                      <div>Auth / Cmd / Dl: <span className="mono">{currentDetail.session.login_attempts} / {currentDetail.session.commands_count} / {currentDetail.session.downloads_count}</span></div>
                      <div>ML: <strong>{clean(currentDetail.session.predicted_label, 'Unclassified')}</strong> ({currentDetail.session.ml_score?.toFixed(4) ?? '—'})</div>
                      <div>ATT&amp;CK: <span className="mono">{currentTechniques.join(', ') || 'None'}</span></div>
                    </div>
                    <div style={{ padding: 8, borderRadius: 4, border: '1px solid var(--ds-border, #252D38)' }}>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>Historical · <span className="mono">{clean(compareDetail.session.session_id)}</span></div>
                      <div>Started: <span className="mono">{workspaceTime(compareDetail.session.start_time)}</span></div>
                      <div>Duration: <span className="mono">{compareDetail.session.duration_sec?.toFixed(2) ?? '—'} s</span></div>
                      <div>Auth / Cmd / Dl: <span className="mono">{compareDetail.session.login_attempts} / {compareDetail.session.commands_count} / {compareDetail.session.downloads_count}</span></div>
                      <div>ML: <strong>{clean(compareDetail.session.predicted_label, 'Unclassified')}</strong> ({compareDetail.session.ml_score?.toFixed(4) ?? '—'})</div>
                      <div>ATT&amp;CK: <span className="mono">{peerTechniques.join(', ') || 'None'}</span></div>
                    </div>
                  </div>
                  <div style={{ display: 'grid', gap: 4 }}>
                    <div><strong>Shared ATT&amp;CK techniques:</strong> <span className="mono">{sharedTechniques.join(', ') || 'None'}</span></div>
                    {compareTarget.matching_features.length > 0 && (
                      <div><strong>Shared behaviors:</strong> {compareTarget.matching_features.join('; ')}</div>
                    )}
                    {compareTarget.differences.length > 0 && (
                      <div><strong>Key behavioral differences:</strong> {compareTarget.differences.join('; ')}</div>
                    )}
                    <div>
                      <strong>Historical alerts ({compareTarget.alerts.length}):</strong>{' '}
                      {compareTarget.alerts.length > 0
                        ? compareTarget.alerts.map((a) => `#${a.id} ${clean(a.alert_type)} (${clean(a.severity)})`).join(', ')
                        : 'None recorded'}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
