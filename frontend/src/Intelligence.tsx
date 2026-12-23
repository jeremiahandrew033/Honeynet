import { useEffect, useState } from 'react';
import { fetchReviewStatus } from './api';
import { AttackMappingPanel } from './AttackMappingPanel';
import type { SessionDetail, SessionRecord, SystemHealthData } from './types';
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

export function SensorStatus({ health }: { health: SystemHealthData | null }) {
  if (!health) return <p>Sensor diagnostics unavailable.</p>;
  const age = health.ingestion.age_seconds;
  const stale = age != null && age >= 900;
  const elapsed = age == null ? 'No recorded checkpoint' : age < 0 ? 'Check server clock' :
    age < 60 ? 'Updated within the last minute' :
    age < 3600 ? `${Math.floor(age / 60)} min ago` :
    age < 86400 ? `${Math.floor(age / 3600)} h ago` : `${Math.floor(age / 86400)} days ago`;
  return <div className="sensor-summary">
    <div>Sensor heartbeat · <strong className={health.container.status === 'Available' ? 'signal-ok' : 'signal-warn'}>{health.container.status}</strong></div>
    <div>{health.container.note}</div>
    <div>Ingestion checkpoint · <strong className={stale || age == null || age < 0 ? 'signal-warn' : 'signal-ok'}>{stale ? 'Stale · ' : ''}{elapsed}</strong></div>
    {health.ingestion.last_synced && <div className="mono">{health.ingestion.last_synced} UTC</div>}
    {stale && <div>No checkpoint update for at least 15 minutes. Check for new Cowrie events and verify the monitor is running.</div>}
  </div>;
}

interface Props {
  sessions: SessionRecord[];
  detail: SessionDetail | null;
  notice: string;
  onSelect: (id: string) => void;
  health: SystemHealthData | null;
  loaded: boolean;
  failed: boolean;
}

export function Intelligence({ sessions, detail, notice, onSelect, health, loaded, failed }: Props) {
  const [probe, setProbe] = useState(0);
  const [inventory, setInventory] = useState<{status: string; model?: string}>({status: 'checking'});
  useEffect(() => {
    let active = true;
    fetchReviewStatus().then(data => { if (active) setInventory(data); })
      .catch(() => { if (active) setInventory({status: 'error'}); });
    return () => { active = false; };
  }, [probe]);
  return <div className="intelligence">
    <div className="soc-page-header"><h1 className="soc-title">AI Intelligence</h1>
      <p className="soc-subtitle">Select a session to inspect ATT&amp;CK evidence. AI review runs only on request.</p></div>
    <div className="soc-grid-equal">
      <section className="soc-panel">
        <div className="soc-panel-header"><h2 className="soc-panel-title">Local model</h2>
          <button className="soc-btn-refresh" type="button" disabled={inventory.status === 'checking'}
            onClick={() => { setInventory({status: 'checking'}); setProbe(n => n + 1); }}>Check status</button></div>
        {inventory.model && <p className="mono">{inventory.model}</p>}
        <p role="status" className={inventory.status === 'verified' ? 'signal-ok' : 'signal-warn'}>{states[inventory.status]}</p>
      </section>
      <section className="soc-panel">
        <div className="soc-panel-header"><h2 className="soc-panel-title">Sensor &amp; ingestion</h2></div>
        <SensorStatus health={health} />
      </section>
    </div>
    {failed && <p role="alert">Sync failed. Displayed telemetry may be out of date.</p>}
    <div className="soc-grid-equal">
      <section className="soc-panel">
        <div className="soc-panel-header"><h2 className="soc-panel-title">Recorded sessions</h2></div>
        {!sessions.length && !failed && <p>{loaded ? 'No recorded sessions yet.' : 'Loading sessions…'}</p>}
        <div className="review-list">{sessions.map(s => <button key={s.session_id} type="button"
          aria-pressed={detail?.session.session_id === s.session_id} onClick={() => onSelect(s.session_id)}>
          <span className="mono">{s.session_id}</span>
          <small>{s.status} · {s.login_attempts} login attempts · {s.commands_count} commands · {s.downloads_count} downloads</small>
        </button>)}</div>
      </section>
      <section className="soc-panel">
        <div className="soc-panel-header"><h2 className="soc-panel-title">Session evidence</h2></div>
        {detail ? <><div className="mono">{detail.session.session_id}</div>
          <AttackMappingPanel mapping={detail.attack_mapping} /></> :
          <p role="status">{notice || 'Select a recorded session to see its evidence.'}</p>}
      </section>
    </div>
  </div>;
}
