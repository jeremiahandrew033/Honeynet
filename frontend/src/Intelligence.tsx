import { useEffect, useState } from 'react';
import { fetchReviewStatus } from './api';
import { Activity, Cpu, Layers } from 'lucide-react';
import { SessionQueue, SessionState } from './SessionQueue';
import { classes, modelScore } from './threatAnalytics';
import { sanitizeTelemetryText as clean } from './tableUtils';
import type { SessionRecord, SystemHealthData } from './types';
import './Intelligence.css';

const states: Record<string, string> = {
  checking: 'Checking local inventory…',
  verified: 'Ollama connected · Installed model matches the configured digest',
  unverified: 'Ollama responded · Model missing or identity check failed',
  disabled: 'Local review disabled or configuration incomplete',
  misconfigured: 'Check the configured model tag and digest',
  unavailable: 'Ollama inventory unavailable',
  error: 'Unable to reach the review status service',
};

const guidance: Record<string, string> = {
  empty_inventory: 'Ollama lists no models. Check OLLAMA_MODELS in the terminal that starts Ollama, then restart it with the folder containing your models.',
  missing_tag: 'Ollama cannot find this tag. Compare the full name and version with ollama list.',
  duplicate_tag: 'Multiple entries match this tag. Check the local model inventory before retrying.',
  remote_model: 'This tag points to a remote model. Choose a locally installed model for review.',
  digest_mismatch: 'The installed model differs from the trusted digest. Verify its source and version before updating the configuration.',
  invalid_size: 'Ollama reported an invalid model size. Check that the local model files are complete.',
  invalid_inventory: 'Ollama returned an unexpected model list. Check the local Ollama service.',
};

export function SensorStatus({ health }: { health: SystemHealthData | null }) {
  if (!health) return <p>Sensor diagnostics unavailable.</p>;
  const age = health.ingestion.age_seconds;
  const stale = !health.live_lab && age != null && age >= 900;
  const elapsed = age == null ? 'No recorded checkpoint' : age < 0 ? 'Check server clock' :
    age < 60 ? 'Updated within the last minute' :
    age < 3600 ? `${Math.floor(age / 60)} min ago` :
    age < 86400 ? `${Math.floor(age / 3600)} h ago` : `${Math.floor(age / 86400)} days ago`;
  return <div className="sensor-summary">
    <div>Sensor heartbeat · <strong className={health.container.status === 'Available' ? 'signal-ok' : 'signal-warn'}>{health.container.status}</strong></div>
    <div>{health.container.note}</div>
    <div>Ingestion checkpoint · <strong className={stale || age == null || age < 0 ? 'signal-warn' : 'signal-ok'}>{stale ? 'Stale · ' : ''}{elapsed}</strong></div>
    {health.ingestion.last_synced && <div className="mono">{health.ingestion.last_synced} UTC</div>}
    {health.live_lab && <div>Monitor · {health.live_lab.monitor}. A quiet log can leave the checkpoint unchanged.</div>}
    {stale && <div>No checkpoint update for at least 15 minutes. Check for new Cowrie events and verify the monitor is running.</div>}
  </div>;
}

interface Props {
  demo: boolean;
  sessions: SessionRecord[];
  onInspect: (id: string) => void;
  health: SystemHealthData | null;
  loaded: boolean;
  failed: boolean;
}

export function Intelligence({ demo, sessions, onInspect, health, loaded, failed }: Props) {
  const [probe, setProbe] = useState(0);
  const [inventory, setInventory] = useState<Awaited<ReturnType<typeof fetchReviewStatus>>>({status: 'checking'});
  useEffect(() => {
    let active = true;
    fetchReviewStatus().then(data => { if (active) setInventory(data); })
      .catch(() => { if (active) setInventory({status: 'error'}); });
    return () => { active = false; };
  }, [probe]);
  const [filter, setFilter] = useState('All');
  const [reviewOnly, setReviewOnly] = useState(false);
  const [search, setSearch] = useState('');
  const query = search.trim().toLowerCase();
  const matches = sessions.filter(s => (!reviewOnly || s.ml_review_required === 1) &&
    (!query || [s.source_ip, s.session_id].some(field => clean(field, '').toLowerCase().includes(query))));
  const groups = classes.map(c => ({ ...c, rows: matches.filter(s => s.predicted_label === c.value) }));
  const rows = groups.find(g => g.label === filter)?.rows ?? matches;
  const scored = sessions.filter(s => modelScore(s.ml_score) !== null).length;
  const reset = () => { setFilter('All'); setReviewOnly(false); setSearch(''); };

  return <div className="intelligence">
    <div className="soc-page-header">
      <div>
        <h1 className="soc-title">AI Intelligence</h1>
        <p className="soc-subtitle">Review classifier labels, inspect rule evidence and request a local AI review.</p>
      </div>
      {loaded && <span className="intel-tag">{failed ? 'Stale snapshot' : 'Latest sessions'} · {sessions.length} loaded</span>}
    </div>
    <section className="soc-panel">
      <div className="soc-panel-header">
        <h2 className="soc-panel-title"><Layers size={17} /> ML classification</h2>
        {sessions.length > 0 && <span className="intel-muted">{scored} of {sessions.length} scored</span>}
      </div>
      {sessions.length > 0 ? <>
        {demo && <p className="signal-warn">Demo labels are scripted examples. The classifier did not generate them.</p>}
        <div className="intel-controls">
          <input className="soc-search-input" type="search" aria-label="Find session or IP"
            placeholder="Search session ID or source IP" value={search} onChange={e => setSearch(e.target.value)} />
          <label><input type="checkbox" checked={reviewOnly} onChange={e => setReviewOnly(e.target.checked)} /> Needs review</label>
          <button type="button" className="soc-btn-refresh" onClick={reset} disabled={!search && !reviewOnly && filter === 'All'}>Reset filters</button>
        </div>
        <div className="intel-classes" role="group" aria-label="Filter by ML label">
          {groups.map(group => (
            <button type="button" key={group.label} data-label={group.value} aria-pressed={filter === group.label}
              onClick={() => setFilter(filter === group.label ? 'All' : group.label)}>
              <span>{group.label}</span><strong>{group.rows.length}</strong>
              <span className="intel-track"><span style={{ width: (group.rows.length * 100 / (matches.length || 1)) + '%' }} /></span>
            </button>
          ))}
        </div>
        <p className="intel-muted">The 0–1 score shows how strongly the random forest supports its predicted class.
          Scores are uncalibrated and cannot estimate the probability of an attack.
          {' '}“Needs review” flags a session for a human analyst, independently of local AI.</p>
      </> : <SessionState loaded={loaded} failed={failed} />}
    </section>
    <section className="soc-panel">
      <div className="soc-panel-header">
        <h2 className="soc-panel-title">Session evidence</h2>
        {loaded && <span role="status">{rows.length} matching sessions</span>}
      </div>
      {rows.length > 0 ? <SessionQueue key={JSON.stringify([filter, search, reviewOnly])} rows={rows} onInspect={onInspect} /> :
        <p className="intel-muted">{sessions.length ? 'No matches. Clear a filter or reset the search.' : 'Evidence appears when a session is available.'}</p>}
    </section>
    <div className="soc-grid-equal">
      <section className="soc-panel">
        <div className="soc-panel-header"><h2 className="soc-panel-title"><Cpu size={17} /> Local AI review</h2>
          <button className="soc-btn-refresh" type="button" disabled={inventory.status === 'checking'}
            onClick={() => { setInventory({status: 'checking'}); setProbe(n => n + 1); }}>Check status</button></div>
        {inventory.model && <p className="mono">{clean(inventory.model)}</p>}
        <p role="status" className={inventory.status === 'verified' ? 'signal-ok' : 'signal-warn'}>
          {inventory.status === 'unverified' ? guidance[inventory.reason ?? ''] ?? states.unverified : states[inventory.status] ?? states.error}
        </p>
        {inventory.status === 'verified' && <p className="intel-muted">
          This check only reads the model list. Open a session with rule findings and select <strong>Review with local AI</strong> to run the model.
        </p>}
        {inventory.status === 'unavailable' && <p className="intel-muted">Check that Ollama is running on 127.0.0.1:11434, then retry.</p>}
        {!demo && <p className="intel-muted">Monitoring and rule findings stay available when local AI is offline.</p>}
      </section>
      <section className="soc-panel">
        <div className="soc-panel-header"><h2 className="soc-panel-title"><Activity size={17} /> Sensor &amp; ingestion</h2></div>
        {!loaded && !failed ? <p role="status">Loading sensor status…</p> : <SensorStatus health={health} />}
      </section>
    </div>
  </div>;
}
