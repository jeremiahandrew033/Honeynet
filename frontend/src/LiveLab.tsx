import { Activity, ArrowRight } from 'lucide-react';
import type { SystemHealthData } from './types';
import './LiveLab.css';

const states = {
  monitor_starting: ['Waiting for monitor', 'Waiting for the first pass from this launch.'],
  monitor_stale: ['Monitor delayed', 'No pass in 30 seconds. Check the launcher terminal.'],
  monitor_error: ['Monitor error', 'Check the monitor output and log permissions.'],
  no_heartbeat: ['No current sensor heartbeat', 'Check the isolated Cowrie service. Prior records remain available.'],
  no_log: ['Waiting for Cowrie log', 'Check that the sensor can write its JSON log and the monitor can read it.'],
  waiting: ['Waiting for events', 'The monitor can read the log. No complete events have arrived yet.'],
  invalid_time: ['Check timestamps', 'The newest record has a missing, invalid or future time. Check the sensor clock.'],
  quiet: ['Quiet or historical', 'The latest record has an event or arrival time over a minute old.'],
  recent: ['Recent activity', 'The latest record was observed and received within the past minute.'],
};

interface Props {
  health: SystemHealthData;
  paused: boolean;
  failed: boolean;
  onOpen?: () => void;
}

export function LiveLab({ health, paused, failed, onOpen }: Props) {
  const lab = health.live_lab;
  if (!lab) return null;
  const [title, note] = failed ? ['Status unavailable', 'Last successful snapshot. Retry the connection.']
    : paused ? ['Updates paused', 'Resume the stream in Threat Monitoring to refresh these readings.']
    : states[lab.state] ?? ['Unknown status', 'Check the launcher output.'];
  const current = !failed && !paused && lab.state === 'recent';
  if (onOpen) return (
    <button type="button" className="lab-strip" onClick={onOpen} data-recent={current}>
      <Activity size={15} aria-hidden="true" /><strong>Live Lab</strong>
      <span>{title}</span><span className="lab-target">System Health</span><ArrowRight size={14} aria-hidden="true" />
    </button>
  );

  return <section className="soc-panel lab-panel" aria-label="Live Lab diagnostics">
    <div className="soc-panel-header">
      <h2 className="soc-panel-title">Live Lab</h2>
      <strong role="status" className={current ? 'signal-ok' : 'signal-warn'}>{title}</strong>
    </div>
    <p>{note}</p>
    <dl>
      <div><dt>Cowrie heartbeat</dt><dd>{health.container.status}</dd></div>
      <div><dt>Log monitor</dt><dd>{lab.monitor}</dd></div>
      <div><dt>Last record · UTC</dt><dd>{lab.event_at ?? 'No valid time'}</dd></div>
      <div><dt>Received · UTC</dt><dd>{lab.ingested_at ?? 'No records'}</dd></div>
    </dl>
    <p>{lab.external_log ? 'External Cowrie log · Listener health is unknown.' : 'Records persist across restarts.'}
      {' '}Open Threat Monitoring to inspect individual events.</p>
  </section>;
}
