import {
  ResponsiveContainer,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  ScatterChart,
  Scatter,
  ZAxis,
} from 'recharts';
import { chartAxisProps, chartMargin, chartPalette } from './chartTheme';
import { ChartTooltip } from './ChartTooltip';

import { useState } from 'react';
import { SessionQueue, SessionState } from './SessionQueue';
import { indicators, isFlagged, sessionTrend, type Interval } from './threatAnalytics';
import { sanitizeTelemetryText as clean } from './tableUtils';
import type { EventTypeDistribution, SessionRecord } from './types';

interface Props {
  demo: boolean;
  sessions: SessionRecord[];
  distribution: EventTypeDistribution[];
  loaded: boolean;
  failed: boolean;
  onInspect: (id: string) => void;
}

function stamp(start: number, interval: Interval) {
  const date = new Date(start).toISOString();
  return interval === 'hour' ? date.slice(0, 13).replace('T', ' ') + ':00' : date.slice(0, 10);
}

export function BehaviorAnalytics({ demo, sessions, distribution, loaded, failed, onInspect }: Props) {
  const flagDescription = demo ? 'with scripted flags' : 'flagged by ML';
  const [interval, setIntervalSize] = useState<Interval>('hour');
  const [start, setStart] = useState<number | null>(null);
  const [indicator, setIndicator] = useState('');
  const trend = sessionTrend(sessions, interval);
  const peak = Math.max(1, ...trend.map(b => b.rows.length));
  const windowRows = trend.flatMap(b => b.rows);
  const scope = start === null ? windowRows : trend.find(b => b.start === start)?.rows ?? [];
  const active = indicators.find(i => i.name === indicator);
  const rows = active ? scope.filter(active.matches) : scope;
  const reset = () => { setStart(null); setIndicator(''); };

  return <div className="intelligence">
    <div className="soc-page-header">
      <div>
        <h1 className="soc-title">Attack Behavioral Analytics</h1>
        <p className="soc-subtitle">Explore session starts in UTC. Select a time or behavior to narrow the evidence below.</p>
      </div>
      {loaded && <span className="intel-tag">{failed ? 'Stale snapshot' : 'Latest sessions'} · {sessions.length} loaded</span>}
    </div>
    {!sessions.length ? <SessionState loaded={loaded} failed={failed} /> : !trend.length ?
      <p className="intel-empty" role="status">No valid session start times available for a trend.</p> : <>
      <div className="soc-grid-equal">
        <section className="soc-panel">
          <div className="soc-panel-header">
            <h2 className="soc-panel-title">Session starts</h2>
            <div className="intel-controls">
              {(['hour', 'day'] as const).map(unit => (
                <button type="button" className="soc-btn-refresh" key={unit} aria-pressed={interval === unit}
                  onClick={() => { setIntervalSize(unit); reset(); }}>{unit === 'hour' ? '12 hours' : '7 days'}</button>
              ))}
            </div>
          </div>
          <div className="intel-legend"><span>Other sessions</span><span>{demo ? 'Scripted' : 'ML'} suspicious or malicious</span></div>
          <div className="intel-plot" role="group" aria-label="Session starts in UTC">
            {trend.map(bucket => {
              const total = bucket.rows.length;
              const flagged = bucket.rows.filter(isFlagged).length;
              const time = stamp(bucket.start, interval);
              const caption = time + ' UTC · ' + total + ' sessions · ' + flagged + ' ' + flagDescription;
              return <button type="button" key={bucket.start} title={caption} aria-label={caption}
                disabled={!total && start !== bucket.start} aria-pressed={start === bucket.start}
                onClick={() => setStart(start === bucket.start ? null : bucket.start)}>
                <span className="intel-column">
                  <strong>{total || ''}</strong>
                  <span className="intel-stack" style={{ height: total * 100 / peak + '%' }}>
                    <span style={{ height: (flagged * 100 / (total || 1)) + '%' }} />
                  </span>
                </span>
                <span>{interval === 'hour' ? time.slice(11, 13) : time.slice(-2)}</span>
              </button>;
            })}
          </div>
          <p className="intel-muted">{stamp(trend[0].start, interval)} – {stamp(trend[trend.length - 1].start, interval)} UTC
            <br />{windowRows.length} of {sessions.length} loaded sessions in these {interval === 'hour' ? 'hours' : 'days'}.
            {' '}{windowRows.filter(isFlagged).length} {flagDescription}.</p>
        </section>
        <section className="soc-panel">
          <div className="soc-panel-header"><h2 className="soc-panel-title">Observed behavior</h2>
            <span className="intel-muted">{scope.length} sessions</span>
          </div>
          <div className="intel-flags">
            {indicators.map(i => {
              const count = scope.filter(i.matches).length;
              return <button type="button" key={i.name} aria-pressed={indicator === i.name}
                onClick={() => setIndicator(indicator === i.name ? '' : i.name)}>
                <span>{i.name}</span><strong>{count}</strong>
                <span className="intel-track"><span style={{ width: count * 100 / (scope.length || 1) + '%' }} /></span>
              </button>;
            })}
          </div>
          <p className="intel-muted">Each bar counts sessions with that behavior. A session can match several bars.</p>
        </section>
      </div>
      <section className="soc-panel">
        <div className="soc-panel-header">
          <h2 className="soc-panel-title" aria-live="polite">{rows.length} matching sessions · {start === null ? 'Full window' : stamp(start, interval) + ' UTC'}{indicator && ' · ' + indicator}</h2>
          <button type="button" className="soc-btn-refresh" disabled={start === null && !indicator} onClick={reset}>Clear selection</button>
        </div>
        {rows.length ? <>
          <p className="intel-muted">Open a session to inspect its timeline. {demo ? 'Labels in this demo are scripted.' : 'ML scores show uncalibrated class support on a 0–1 scale.'}</p>
          <SessionQueue rows={rows} onInspect={onInspect} key={[interval, start, indicator].join('-')} />
        </> : <p className="intel-empty">No matching sessions in this window. Clear the selection to see all sessions in view.</p>}
      </section>
      {!!rows.length && <section className="soc-panel">
        <div className="soc-panel-header"><h2 className="soc-panel-title">Duration vs login attempts</h2>
          <span className="intel-muted">Bubble size reflects command count</span></div>
        <div style={{ width: '100%', height: 210 }}>
          <ResponsiveContainer width="100%" height="100%">
            <ScatterChart margin={chartMargin}>
              <CartesianGrid stroke={chartPalette.grid} vertical={false} />
              <XAxis type="number" dataKey="duration_sec" name="Duration" unit="s" {...chartAxisProps} />
              <YAxis type="number" dataKey="login_attempts" name="Logins" {...chartAxisProps} allowDecimals={false} width={36} />
              <ZAxis type="number" dataKey="commands_count" range={[40, 200]} />
              <Tooltip
                cursor={{ strokeDasharray: '3 3', stroke: 'rgba(148, 163, 184, 0.35)' }}
                content={<ChartTooltip />}
              />
              <Scatter name="Sessions" data={rows} fill={chartPalette.primaryBlue} isAnimationActive={false} />
            </ScatterChart>
          </ResponsiveContainer>
        </div>
      </section>}
    </>}
    <section className="soc-panel">
      <div className="soc-panel-header"><h2 className="soc-panel-title">Cowrie event distribution</h2>
        <span className="intel-muted">All retained events · Independent of session filters</span></div>
      {distribution.length ? <div className="soc-table-wrapper">
        <table className="soc-table">
          <thead><tr><th>Event type</th><th>Observed count</th></tr></thead>
          <tbody>{distribution.map(d => <tr key={d.event_type}>
            <td className="mono">{clean(d.event_type)}</td><td className="mono">{d.count.toLocaleString()}</td>
          </tr>)}</tbody>
        </table>
      </div> : <p role="status">{failed ? 'Event counts unavailable.' : loaded ? 'No events recorded yet.' : 'Loading events…'}</p>}
    </section>
  </div>;
}
