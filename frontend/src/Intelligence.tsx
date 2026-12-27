import { useEffect, useMemo, useState } from 'react';
import {
  analyzeIncident,
  fetchReviewStatus,
  fetchSessionCorrelation,
  fetchSessionDetail,
} from './api';
import {
  Activity,
  Bot,
  Cpu,
  FileSearch,
  GitCompare,
  Layers,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { SessionState } from './SessionQueue';
import { CopyButton, SearchInput, SeverityBadge } from './TablePrimitives';
import { sessionStatus, workspaceTime } from './sessionTelemetry';
import { classes, modelScore } from './threatAnalytics';
import { mlLabelToBadge, sanitizeTelemetryText as clean } from './tableUtils';
import type {
  HistoricalCorrelationData,
  HistoricalSimilarSession,
  LiveEvent,
  SessionDetail,
  SessionRecord,
  SystemHealthData,
} from './types';
import './Intelligence.css';

interface StructuredIncidentAnalysis {
  target_type: string;
  target_id: string;
  session_id: string;
  insufficient_evidence: boolean;
  verified_observations: string[];
  chronological_summary: Array<{ id: number; timestamp: string; event_type: string }>;
  rule_findings: string[];
  ml_prediction: {
    label: string;
    score: number | null;
    review_required: boolean;
    limitation: string;
  };
  mitre_candidates: Array<{ technique_id: string; technique_name: string; tactic: string }>;
  historical_matches: Array<{
    session_id: string;
    similarity_score: number;
    start_time?: string;
    matching_features?: string[];
  }>;
  ai_status: string;
  ai_interpretation: string | null;
  uncertainties: string[];
  recommended_steps: string[];
}

const states: Record<string, string> = {
  checking: 'Checking local inventory…',
  verified: 'Ollama connected · Verified local model',
  unverified: 'Ollama responded · Model unverified',
  disabled: 'Local AI disabled or configuration incomplete',
  misconfigured: 'Configuration incomplete · Check model tag/digest',
  unavailable: 'Ollama offline (127.0.0.1:11434)',
  error: 'Unable to reach review status service',
};

const guidance: Record<string, string> = {
  empty_inventory: 'Ollama lists no models. Verify OLLAMA_MODELS and restart Ollama.',
  missing_tag: 'Configured model tag was not found in local Ollama inventory.',
  duplicate_tag: 'Multiple local entries match this tag.',
  remote_model: 'Remote model tags are disallowed for local-only review.',
  digest_mismatch: 'Installed model digest differs from the trusted configuration.',
  invalid_size: 'Ollama reported an invalid model size.',
  invalid_inventory: 'Ollama returned an unexpected inventory response.',
};

function buildDeterministicSummary(s: SessionRecord): string {
  const proto = clean(s.protocol, 'SSH').toUpperCase();
  const state = sessionStatus(s) === 'closed' ? 'before disconnecting' : 'and remains open';
  const auth =
    s.login_attempts === 0
      ? 'submitted no authentication attempts'
      : `submitted ${s.login_attempts} authentication ${s.login_attempts === 1 ? 'attempt' : 'attempts'} (${s.login_successes} succeeded)`;
  const cmd =
    s.commands_count === 0
      ? 'recorded no commands'
      : `recorded ${s.commands_count} ${s.commands_count === 1 ? 'command' : 'commands'}`;
  const files =
    s.downloads_count > 0 ? ` and ${s.downloads_count} file transfer ${s.downloads_count === 1 ? 'attempt' : 'attempts'}` : '';
  return `The session established an ${proto} connection, ${auth}, and ${cmd}${files} ${state}.`;
}

function classifyIpScope(ip: string | null | undefined): string | null {
  if (!ip) return null;
  if (ip === '127.0.0.1' || ip === '::1') return 'Loopback';
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip) || ip.startsWith('10.') || ip.startsWith('192.168.')) {
    return 'Bridge / private';
  }
  return null;
}

function formatReviewReason(raw: string | null | undefined): string {
  if (!raw) return 'Manual review is recommended for this session.';
  if (raw.toLowerCase().includes('outside_training_range')) {
    return "Some observed characteristics fall outside the model's training range. Manual review is recommended.";
  }
  return 'This session triggered a manual review policy. Verify underlying evidence before acting.';
}

export function SensorStatus({ health }: { health: SystemHealthData | null }) {
  if (!health) return <p>Sensor diagnostics unavailable.</p>;
  const age = health.ingestion.age_seconds;
  const stale = !health.live_lab && age != null && age >= 900;
  const elapsed = age == null ? 'No recorded checkpoint' : age < 0 ? 'Check server clock' :
    age < 60 ? 'Updated within the last minute' :
    age < 3600 ? `${Math.floor(age / 60)} min ago` :
    age < 86400 ? `${Math.floor(age / 3600)} h ago` : `${Math.floor(age / 86400)} days ago`;
  return (
    <div className="sensor-summary">
      <div>Sensor heartbeat · <strong className={health.container.status === 'Available' ? 'signal-ok' : 'signal-warn'}>{health.container.status}</strong></div>
      <div>{health.container.note}</div>
      <div>Ingestion checkpoint · <strong className={stale || age == null || age < 0 ? 'signal-warn' : 'signal-ok'}>{stale ? 'Stale · ' : ''}{elapsed}</strong></div>
      {health.ingestion.last_synced && <div className="mono">{health.ingestion.last_synced} UTC</div>}
    </div>
  );
}

interface Props {
  demo: boolean;
  sessions: SessionRecord[];
  onInspect: (id: string, event?: LiveEvent) => void;
  onAskCopilot?: (sessionId: string) => void;
  health: SystemHealthData | null;
  loaded: boolean;
  failed: boolean;
}

export function Intelligence({ demo, sessions, onInspect, onAskCopilot, health: _health, loaded, failed }: Props) {
  const [probe, setProbe] = useState(0);
  const [inventory, setInventory] = useState<Awaited<ReturnType<typeof fetchReviewStatus>>>({ status: 'checking' });
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobilePane, setMobilePane] = useState<'queue' | 'detail'>('queue');
  const [filter, setFilter] = useState('All');
  const [reviewOnly, setReviewOnly] = useState(false);
  const [sortBy, setSortBy] = useState<'risk' | 'recent'>('risk');
  const [search, setSearch] = useState('');

  // Structured Local AI & Evidence state (per-session)
  const [analysis, setAnalysis] = useState<StructuredIncidentAnalysis | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);

  // Historical Correlation & Side-by-Side Comparison
  const [corr, setCorr] = useState<HistoricalCorrelationData | null>(null);
  const [corrLoading, setCorrLoading] = useState(false);
  const [compareTarget, setCompareTarget] = useState<HistoricalSimilarSession | null>(null);
  const [compareDetail, setCompareDetail] = useState<SessionDetail | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);

  useEffect(() => {
    let active = true;
    fetchReviewStatus()
      .then((data) => { if (active) setInventory(data); })
      .catch(() => { if (active) setInventory({ status: 'error' }); });
    return () => { active = false; };
  }, [probe]);

  const query = search.trim().toLowerCase();
  const matches = useMemo(
    () =>
      sessions.filter(
        (s) =>
          (!reviewOnly || s.ml_review_required === 1) &&
          (!query || [s.source_ip, s.session_id, s.sensor].some((f) => clean(f, '').toLowerCase().includes(query))),
      ),
    [sessions, reviewOnly, query],
  );

  const groups = useMemo(
    () => classes.map((c) => ({ ...c, rows: matches.filter((s) => s.predicted_label === c.value) })),
    [matches],
  );

  const filteredRows = useMemo(() => {
    const base = groups.find((g) => g.label === filter)?.rows ?? matches;
    return [...base].sort((a, b) => {
      if (sortBy === 'recent') {
        return (b.start_time ?? '').localeCompare(a.start_time ?? '');
      }
      const rank = (s: SessionRecord) =>
        (s.predicted_label === 'MALICIOUS' ? 1000 : s.predicted_label === 'SUSPICIOUS' ? 500 : 0) +
        (s.ml_review_required === 1 ? 200 : 0) +
        (s.commands_count || 0) * 10 +
        (s.login_attempts || 0);
      return rank(b) - rank(a) || (b.start_time ?? '').localeCompare(a.start_time ?? '');
    });
  }, [groups, filter, matches, sortBy]);

  // Preserve selection during refresh; default to top matching session
  const activeSession = useMemo(() => {
    if (selectedId) {
      const found = sessions.find((s) => s.session_id === selectedId);
      if (found) return found;
    }
    return filteredRows[0] ?? null;
  }, [selectedId, sessions, filteredRows]);

  const activeSessionId = activeSession?.session_id ?? null;

  useEffect(() => {
    setAnalysis(null);
    setAnalysisError(null);
    setCompareTarget(null);
    setCompareDetail(null);
    if (!activeSessionId || demo) {
      setCorr(null);
      return;
    }
    let active = true;
    setCorrLoading(true);
    fetchSessionCorrelation(activeSessionId)
      .then((res: HistoricalCorrelationData) => { if (active) setCorr(res); })
      .catch(() => { if (active) setCorr(null); })
      .finally(() => { if (active) setCorrLoading(false); });
    return () => { active = false; };
  }, [activeSessionId, demo]);

  const runSessionAnalysis = (sessionId: string) => {
    if (analysisLoading) return;
    setAnalysisLoading(true);
    setAnalysisError(null);
    analyzeIncident('session', sessionId)
      .then((res: StructuredIncidentAnalysis) => {
        if (res.session_id === sessionId) setAnalysis(res);
      })
      .catch((err: unknown) => {
        setAnalysisError(err instanceof Error ? err.message : 'Unable to generate structured session analysis.');
      })
      .finally(() => {
        setAnalysisLoading(false);
      });
  };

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

  const reviewRequiredCount = sessions.filter((s) => s.ml_review_required === 1).length;
  const reset = () => { setFilter('All'); setReviewOnly(false); setSearch(''); };

  const localAiBadgeVariant =
    inventory.status === 'verified' ? 'active' : inventory.status === 'checking' ? 'neutral' : 'medium';

  return (
    <div className="intelligence">
      {/* Top Toolbar */}
      <div className="soc-page-header">
        <div>
          <h1 className="soc-title">AI Intelligence</h1>
          <p className="soc-subtitle">
            Deterministic telemetry, uncalibrated ML support, historical correlation, and local AI analysis.
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <SeverityBadge
            label={
              inventory.status === 'verified' && inventory.model
                ? `Local AI: ${clean(inventory.model)}`
                : inventory.status === 'checking'
                  ? 'Local AI: Checking…'
                  : inventory.status === 'disabled'
                    ? 'Local AI: Disabled'
                    : inventory.status === 'unavailable'
                      ? 'Local AI: Offline'
                      : `Local AI: ${clean(inventory.status)}`
            }
            variant={localAiBadgeVariant}
          />
          {loaded && (
            <span className="intel-tag">
              {failed ? 'Stale snapshot' : 'Loaded sessions'} · {sessions.length}
            </span>
          )}
          <button
            type="button"
            className="viewer-button"
            disabled={inventory.status === 'checking'}
            onClick={() => { setInventory({ status: 'checking' }); setProbe((n) => n + 1); }}
          >
            <RefreshCw size={13} />
            <span>Check Local AI</span>
          </button>
          {onAskCopilot && activeSession && (
            <button type="button" className="viewer-button primary" onClick={() => onAskCopilot(activeSession.session_id)}>
              <Bot size={14} />
              <span>Ask Copilot</span>
            </button>
          )}
        </div>
      </div>

      {/* Classification Summary Strip */}
      {sessions.length > 0 && (
        <section className="soc-metrics-strip" aria-label="Classification summary">
          {groups.map((group) => {
            const active = filter === group.label && !reviewOnly;
            return (
              <button
                key={group.label}
                type="button"
                className="soc-metric-card"
                aria-pressed={active}
                onClick={() => { setReviewOnly(false); setFilter(filter === group.label ? 'All' : group.label); }}
                style={{
                  textAlign: 'left',
                  cursor: 'pointer',
                  background: active ? 'var(--ds-accent-subtle)' : undefined,
                }}
              >
                <div className="soc-metric-head">
                  <span className="soc-metric-label">{group.label}</span>
                  <Layers size={14} className="soc-metric-icon" aria-hidden="true" />
                </div>
                <div className="soc-metric-value">{group.rows.length}</div>
                <div className="soc-metric-context">In {sessions.length} loaded sessions</div>
              </button>
            );
          })}
          <button
            type="button"
            className="soc-metric-card tone-warning"
            aria-pressed={reviewOnly}
            onClick={() => { setFilter('All'); setReviewOnly((r) => !r); }}
            style={{
              textAlign: 'left',
              cursor: 'pointer',
              background: reviewOnly ? 'var(--ds-accent-subtle)' : undefined,
            }}
          >
            <div className="soc-metric-head">
              <span className="soc-metric-label">Needs Review</span>
              <ShieldAlert size={14} className="soc-metric-icon" aria-hidden="true" />
            </div>
            <div className="soc-metric-value">{reviewRequiredCount}</div>
            <div className="soc-metric-context">Human review flagged</div>
          </button>
          <button
            type="button"
            className="soc-metric-card"
            aria-pressed={filter === 'All' && !reviewOnly}
            onClick={reset}
            style={{ textAlign: 'left', cursor: 'pointer' }}
          >
            <div className="soc-metric-head">
              <span className="soc-metric-label">All Loaded</span>
              <Activity size={14} className="soc-metric-icon" aria-hidden="true" />
            </div>
            <div className="soc-metric-value">{sessions.length}</div>
            <div className="soc-metric-context">Loaded buffer scope</div>
          </button>
        </section>
      )}

      {!sessions.length ? (
        <SessionState loaded={loaded} failed={failed} />
      ) : (
        <>
          <div className="intel-mobile-tabs" role="tablist" aria-label="Intelligence workspace panes">
            <button
              type="button"
              role="tab"
              aria-selected={mobilePane === 'queue'}
              className={`soc-seg-btn ${mobilePane === 'queue' ? 'active' : ''}`}
              onClick={() => setMobilePane('queue')}
            >
              Session Queue ({filteredRows.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mobilePane === 'detail'}
              className={`soc-seg-btn ${mobilePane === 'detail' ? 'active' : ''}`}
              onClick={() => setMobilePane('detail')}
            >
              Session Analysis
            </button>
          </div>

          {/* Master-Detail Workspace */}
          <div className="intel-master-detail">
            {/* Left Panel: Session Intelligence Queue */}
            <aside className={`soc-panel intel-queue-panel ${mobilePane !== 'queue' ? 'intel-pane-hidden' : ''}`} aria-label="Session intelligence queue">
              <div className="soc-panel-header">
                <h2 className="soc-panel-title">Session Queue</h2>
                <span className="soc-panel-meta">{filteredRows.length} matching</span>
              </div>
              <SearchInput
                value={search}
                onChange={setSearch}
                placeholder="Search session ID or IP…"
                ariaLabel="Find session or IP"
              />
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap' }}>
                <select
                  className="soc-select"
                  aria-label="Sort session queue"
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as 'risk' | 'recent')}
                  style={{ height: 30, padding: '0 8px', fontSize: 12 }}
                >
                  <option value="risk">Sort: Risk priority</option>
                  <option value="recent">Sort: Most recent</option>
                </select>
                {(search || reviewOnly || filter !== 'All') && (
                  <button type="button" className="session-link" style={{ fontSize: 12 }} onClick={reset}>
                    Reset filters
                  </button>
                )}
              </div>

              <div className="intel-queue-scroll">
                {filteredRows.map((s) => {
                  const selected = activeSession?.session_id === s.session_id;
                  const ipScope = classifyIpScope(s.source_ip);
                  return (
                    <button
                      key={s.session_id}
                      type="button"
                      className="intel-queue-item"
                      aria-pressed={selected}
                      onClick={() => {
                        setSelectedId(s.session_id);
                        setMobilePane('detail');
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                        <strong className="mono" style={{ fontSize: 12.5 }}>{clean(s.session_id).slice(0, 14)}</strong>
                        <SeverityBadge label={s.predicted_label || 'UNCLASS.'} variant={mlLabelToBadge(s.predicted_label)} />
                      </div>
                      <div className="mono" style={{ fontSize: 11.5, color: 'var(--ds-text-secondary)' }}>
                        {clean(s.source_ip, 'Unknown')}{ipScope ? ` (${ipScope})` : ''}
                      </div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, color: 'var(--ds-text-muted)' }}>
                        <span>{s.login_attempts} auth · {s.commands_count} cmd · {s.downloads_count} dl</span>
                        {s.ml_review_required === 1 && <span className="signal-warn">Review</span>}
                      </div>
                    </button>
                  );
                })}
                {filteredRows.length === 0 && (
                  <p className="intel-muted">No sessions match current filters.</p>
                )}
              </div>
            </aside>

            {/* Right Panel: Selected Session Analysis */}
            <section className={`soc-panel intel-detail-panel ${mobilePane !== 'detail' ? 'intel-pane-hidden' : ''}`} aria-label="Selected session intelligence">
              {!activeSession ? (
                <p className="intel-muted">Select a session from the queue to inspect its deterministic telemetry, ML support, rule findings, and historical correlations.</p>
              ) : (
                <>
                  {/* Section A: Session Overview */}
                  <div className="intel-section-box">
                    <div className="intel-section-head">
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <h2 className="soc-panel-title mono">{clean(activeSession.session_id)}</h2>
                          <CopyButton value={activeSession.session_id} label="session ID" />
                          <SeverityBadge label={sessionStatus(activeSession)} variant={sessionStatus(activeSession) === 'active' ? 'active' : 'neutral'} />
                          <SeverityBadge label={activeSession.predicted_label || 'UNCLASSIFIED'} variant={mlLabelToBadge(activeSession.predicted_label)} />
                        </div>
                        <span className="intel-muted">Started {workspaceTime(activeSession.start_time)}</span>
                      </div>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                        <button type="button" className="viewer-button" onClick={() => onInspect(activeSession.session_id)}>
                          <FileSearch size={14} />
                          <span>Open Inspector</span>
                        </button>
                        <button
                          type="button"
                          className="viewer-button primary"
                          disabled={analysisLoading}
                          onClick={() => runSessionAnalysis(activeSession.session_id)}
                        >
                          <Cpu size={14} />
                          <span>{analysisLoading ? 'Analyzing…' : 'Analyze with Local AI'}</span>
                        </button>
                      </div>
                    </div>

                    <dl className="intel-kv-grid">
                      <div><dt>Observed Source</dt><dd className="mono">{clean(activeSession.source_ip)}:{activeSession.source_port}</dd></div>
                      <div><dt>Protocol / Sensor</dt><dd className="mono">{clean(activeSession.protocol)} · {clean(activeSession.sensor)}</dd></div>
                      <div><dt>Duration</dt><dd className="mono">{activeSession.duration_sec.toFixed(1)}s</dd></div>
                      <div><dt>Activity Counts</dt><dd className="mono">{activeSession.login_attempts} auth · {activeSession.commands_count} cmd · {activeSession.downloads_count} dl</dd></div>
                    </dl>
                  </div>

                  {/* Section B: Deterministic Telemetry Summary */}
                  <div className="intel-section-box">
                    <div className="intel-section-head">
                      <h3>Telemetry Summary (Deterministic)</h3>
                      <SeverityBadge label="Available offline" variant="neutral" />
                    </div>
                    <p style={{ margin: 0, fontSize: 13 }}>{buildDeterministicSummary(activeSession)}</p>
                  </div>

                  {/* Section C: ML Classification */}
                  <div className="intel-section-box">
                    <div className="intel-section-head">
                      <h3>ML Classification &amp; Review</h3>
                      <span className="mono" style={{ fontSize: 12 }}>
                        Support score: {modelScore(activeSession.ml_score)?.toFixed(4) ?? 'Unscored'} (uncalibrated)
                      </span>
                    </div>
                    <p className="intel-muted" style={{ margin: 0 }}>
                      Random Forest scores reflect tree-vote support (0–1) and are uncalibrated; a score of 1.0000 is not a probability of attack.
                    </p>
                    {activeSession.ml_review_required === 1 && (
                      <div className="inv-warning" role="status">
                        <div>{formatReviewReason(activeSession.ml_review_reasons)}</div>
                        {activeSession.ml_review_reasons && (
                          <details style={{ marginTop: 4, fontSize: 11.5 }}>
                            <summary style={{ cursor: 'pointer', color: 'var(--ds-accent-hover)' }}>Technical reason</summary>
                            <pre style={{ margin: '4px 0 0', whiteSpace: 'pre-wrap' }}>{clean(activeSession.ml_review_reasons)}</pre>
                          </details>
                        )}
                      </div>
                    )}
                  </div>

                  {/* Section D & E: Structured Rules + Local AI Analysis */}
                  <div className="intel-section-box">
                    <div className="intel-section-head">
                      <h3>Rule Findings &amp; Local AI Analysis</h3>
                      <SeverityBadge
                        label={
                          analysis
                            ? `AI: ${clean(analysis.ai_status)}`
                            : inventory.status === 'verified'
                              ? 'Ready for Local AI'
                              : states[inventory.status] ?? 'Unavailable'
                        }
                        variant={analysis?.ai_status === 'ok' || inventory.status === 'verified' ? 'active' : 'neutral'}
                      />
                    </div>
                    {inventory.status === 'unverified' && (
                      <p className="signal-warn" style={{ margin: 0, fontSize: 12 }}>
                        {guidance[inventory.reason ?? ''] ?? states.unverified}
                      </p>
                    )}
                    {analysisError && <p role="alert" className="signal-warn" style={{ margin: 0 }}>{clean(analysisError)}</p>}
                    {analysisLoading && <p role="status" className="intel-muted" style={{ margin: 0 }}>Running deterministic evidence compilation and local AI review…</p>}
                    {!analysis && !analysisLoading && !analysisError && (
                      <p className="intel-muted" style={{ margin: 0 }}>
                        Click <strong>Analyze with Local AI</strong> to compile verified observations, deterministic rule/ATT&amp;CK findings, and local Qwen3.5:9b interpretation (when verified).
                      </p>
                    )}
                    {analysis && (
                      <div style={{ display: 'grid', gap: 10 }}>
                        <div>
                          <strong style={{ fontSize: 12 }}>Rule-Based Findings ({analysis.rule_findings.length})</strong>
                          {analysis.rule_findings.length > 0 ? (
                            <ul style={{ margin: '4px 0 0', paddingLeft: 18, fontSize: 12.5 }}>
                              {analysis.rule_findings.map((rf, i) => <li key={i}>{clean(rf)}</li>)}
                            </ul>
                          ) : (
                            <p className="intel-muted" style={{ margin: '4px 0 0' }}>No deterministic rule candidates triggered.</p>
                          )}
                        </div>
                        <div>
                          <strong style={{ fontSize: 12 }}>Local AI Interpretation (Advisory)</strong>
                          <p style={{ margin: '4px 0 0', fontSize: 12.5 }}>
                            {analysis.ai_interpretation
                              ? clean(analysis.ai_interpretation)
                              : analysis.insufficient_evidence
                                ? 'Skipped due to insufficient behavioral evidence.'
                                : 'Local AI advisory unavailable; deterministic telemetry and rule findings remain complete.'}
                          </p>
                        </div>
                        {analysis.uncertainties.length > 0 && (
                          <div>
                            <strong style={{ fontSize: 12 }}>Uncertainties &amp; Next Steps</strong>
                            <ul style={{ margin: '4px 0 0', paddingLeft: 18, fontSize: 12 }}>
                              {analysis.uncertainties.map((u, i) => <li key={`u-${i}`} className="intel-muted">{clean(u)}</li>)}
                              {analysis.recommended_steps.map((st, i) => <li key={`s-${i}`}>{clean(st)}</li>)}
                            </ul>
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  {/* Stage 5: Similar Previous Sessions & Side-by-Side Comparison */}
                  <div className="intel-section-box">
                    <div className="intel-section-head">
                      <h3>Similar Previous Sessions</h3>
                      <span className="intel-muted">Behavioral similarity</span>
                    </div>
                    <p className="intel-muted" style={{ margin: 0 }}>
                      Similar behavior does not establish that the same person performed both sessions.
                    </p>
                    {demo ? (
                      <p className="intel-muted" style={{ margin: 0 }}>Historical correlation is disabled in synthetic Demo Mode.</p>
                    ) : corrLoading ? (
                      <p className="intel-muted" style={{ margin: 0 }}>Searching historical behavioral summaries…</p>
                    ) : corr?.status === 'ok' && corr.similar_sessions.length > 0 ? (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        {corr.similar_sessions.map((m) => (
                          <div
                            key={m.session_id}
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              gap: 8,
                              padding: '8px 10px',
                              borderRadius: 6,
                              border: '1px solid var(--ds-border)',
                              background: 'var(--ds-surface)',
                              flexWrap: 'wrap',
                            }}
                          >
                            <div>
                              <span className="mono" style={{ fontWeight: 600 }}>{clean(m.session_id)}</span>{' '}
                              <SeverityBadge label={`${m.similarity_score}/100`} variant="neutral" />
                              {m.matching_features && m.matching_features.length > 0 && (
                                <div className="intel-muted">{m.matching_features.slice(0, 3).map((f) => clean(f)).join(' · ')}</div>
                              )}
                            </div>
                            <button type="button" className="viewer-button" onClick={() => void handleCompare(m)}>
                              <GitCompare size={13} />
                              <span>{compareTarget?.session_id === m.session_id ? 'Hide comparison' : 'Compare'}</span>
                            </button>
                          </div>
                        ))}
                        {compareTarget && (
                          <div style={{ marginTop: 6, overflowX: 'auto' }}>
                            {compareLoading ? (
                              <p className="intel-muted">Loading {clean(compareTarget.session_id)} for comparison…</p>
                            ) : compareDetail ? (
                              <table className="intel-compare-table" aria-label="Session behavioral comparison">
                                <thead>
                                  <tr>
                                    <th>Characteristic</th>
                                    <th>Current ({clean(activeSession.session_id).slice(0, 12)})</th>
                                    <th>Previous ({clean(compareDetail.session.session_id).slice(0, 12)})</th>
                                  </tr>
                                </thead>
                                <tbody>
                                  <tr>
                                    <td>Classification</td>
                                    <td>{clean(activeSession.predicted_label, 'UNCLASS.')}</td>
                                    <td>{clean(compareDetail.session.predicted_label, 'UNCLASS.')}</td>
                                  </tr>
                                  <tr>
                                    <td>Duration</td>
                                    <td className="mono">{activeSession.duration_sec.toFixed(1)}s</td>
                                    <td className="mono">{compareDetail.session.duration_sec.toFixed(1)}s</td>
                                  </tr>
                                  <tr>
                                    <td>Auth / Cmd / Files</td>
                                    <td className="mono">{activeSession.login_attempts} / {activeSession.commands_count} / {activeSession.downloads_count}</td>
                                    <td className="mono">{compareDetail.session.login_attempts} / {compareDetail.session.commands_count} / {compareDetail.session.downloads_count}</td>
                                  </tr>
                                  <tr>
                                    <td>ATT&amp;CK Candidates</td>
                                    <td className="mono">{analysis?.mitre_candidates.map((c) => c.technique_id).join(', ') || 'Run analysis'}</td>
                                    <td className="mono">{compareDetail.attack_mapping?.candidates?.map((c) => c.technique_id).join(', ') || 'None'}</td>
                                  </tr>
                                </tbody>
                              </table>
                            ) : (
                              <p className="intel-muted">Unable to load comparison details for {clean(compareTarget.session_id)}.</p>
                            )}
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="intel-muted" style={{ margin: 0 }}>
                        Insufficient behavioral evidence or no similar historical sessions matched the threshold.
                      </p>
                    )}
                  </div>
                </>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
