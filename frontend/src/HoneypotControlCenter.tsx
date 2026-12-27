import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Database,
  HardDrive,
  Network,
  RefreshCw,
  Server,
  Shield,
  Terminal,
} from 'lucide-react';
import { fetchControlCenter } from './api';
import { MetricCard } from './MetricCard';
import { SeverityBadge } from './TablePrimitives';
import { sanitizeTelemetryText } from './tableUtils';
import { workspaceTime } from './sessionTelemetry';
import type { BadgeVariant } from './tableUtils';
import type { ControlCenterData, LiveEvent } from './types';

interface HoneypotControlCenterProps {
  demoMode: boolean;
  onInspectSession: (event: LiveEvent) => void;
}

function stateToBadge(state: string): { label: string; variant: BadgeVariant } {
  const s = state.toLowerCase();
  if (s === 'healthy' || s === 'online' || s === 'available' || s === 'verified') {
    return { label: s.toUpperCase(), variant: 'active' };
  }
  if (s === 'stale' || s === 'unverified' || s === 'disabled') {
    return { label: s.toUpperCase(), variant: 'medium' };
  }
  if (s === 'offline' || s === 'unavailable') {
    return { label: s.toUpperCase(), variant: 'high' };
  }
  return { label: s.toUpperCase(), variant: 'neutral' };
}

export const HoneypotControlCenter: React.FC<HoneypotControlCenterProps> = ({
  demoMode,
  onInspectSession,
}) => {
  const [data, setData] = useState<ControlCenterData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string>('');
  const inflightRef = useRef<boolean>(false);

  const load = useCallback(async (force = false) => {
    if (inflightRef.current) return;
    inflightRef.current = true;
    setLoading(true);
    setError('');
    try {
      const res: ControlCenterData = await fetchControlCenter(force);
      setData(res);
    } catch {
      setError('Unable to load Control Center diagnostics. Last snapshot retained if available.');
    } finally {
      inflightRef.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(false);
  }, [load]);

  const infra = data?.infrastructure;
  const tel = data?.telemetry;
  const net = data?.network;
  const diag = data?.diagnostics;

  const infraRows = infra
    ? [
        { name: 'Docker Engine', item: infra.docker, detail: infra.docker.note || 'CLI/socket check' },
        { name: 'Cowrie Container', item: infra.cowrie_container, detail: infra.cowrie_container.note || 'Sensor container' },
        { name: 'SSH Listener', item: infra.ssh_listener, detail: infra.ssh_listener.binding || '127.0.0.1:2222' },
        { name: 'Tailscale VPN', item: infra.vpn, detail: infra.vpn.tailscale_ips?.join(', ') || infra.vpn.detail || 'Loopback only' },
        { name: 'Private Forwarding', item: infra.private_forwarding, detail: infra.private_forwarding.target || infra.private_forwarding.detail || 'TCP 2222' },
        { name: 'Database', item: infra.database, detail: infra.database.status || 'SQLite' },
        { name: 'Log Ingestion', item: infra.ingestion, detail: infra.ingestion.last_synced ? `Last sync ${infra.ingestion.last_synced}` : infra.ingestion.status || '—' },
        { name: 'ML Classifier', item: infra.ml_model, detail: infra.ml_model.status || 'Random Forest' },
        { name: 'Local AI (Ollama)', item: infra.local_ai, detail: infra.local_ai.detail || 'Opt-in review' },
      ]
    : [];

  return (
    <div className="soc-dash">
      <header className="soc-dash-header">
        <div>
          <h1 className="soc-dash-title">Honeypot Control Center</h1>
          <p className="soc-dash-subtitle">
            {demoMode
              ? 'DEMO MODE · Synthetic demonstration telemetry only — no live sensor or VPN access.'
              : 'Read-only infrastructure health, aggregate telemetry, private VPN isolation, and diagnostics.'}
          </p>
        </div>

        <div className="soc-dash-status">
          <div className="soc-dash-status-item">
            <span className="soc-dash-status-label">Last Diagnostic</span>
            <span className="soc-dash-status-val">
              {diag?.checked_at ? workspaceTime(diag.checked_at) : loading ? 'Checking…' : 'Unavailable'}
            </span>
          </div>
          <button
            type="button"
            className="viewer-button"
            onClick={() => void load(true)}
            disabled={loading}
          >
            <RefreshCw size={14} aria-hidden="true" />
            <span>{loading ? 'Refreshing…' : 'Refresh'}</span>
          </button>
        </div>
      </header>

      {error && (
        <div className="workspace-notice" role="alert" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
          <span>{error}</span>
          <button type="button" className="viewer-button" onClick={() => void load(true)}>Retry</button>
        </div>
      )}

      {/* B. Live Telemetry */}
      <section className="soc-metrics-grid cols-4" aria-label="Live telemetry aggregates">
        <MetricCard
          label="Active / Total Sessions"
          value={tel ? `${tel.active_sessions} / ${tel.total_sessions}` : undefined}
          context="All retained database records"
          icon={Server}
          tone={tel && tel.active_sessions > 0 ? 'success' : 'default'}
          loading={loading && !data}
        />
        <MetricCard
          label="Failed Logins"
          value={tel?.failed_logins?.toLocaleString()}
          context="cowrie.login.failed events"
          icon={Shield}
          tone={tel && tel.failed_logins > 0 ? 'warning' : 'default'}
          loading={loading && !data}
        />
        <MetricCard
          label="Command Activity"
          value={tel?.command_activity?.toLocaleString()}
          context={`${tel?.file_transfers ?? 0} file transfer events`}
          icon={Terminal}
          tone="default"
          loading={loading && !data}
        />
        <MetricCard
          label="Unique Observed IPs"
          value={tel?.unique_observed_ips?.toLocaleString()}
          context={tel?.last_recorded_activity ? `Latest ${workspaceTime(tel.last_recorded_activity)}` : 'No events recorded (IP != person)'}
          icon={Activity}
          tone="info"
          loading={loading && !data}
        />
      </section>

      <div className="soc-dash-grid">
        {/* A. Infrastructure Health */}
        <section className="soc-dash-panel soc-col-6" aria-label="Infrastructure Health">
          <div className="soc-dash-panel-head">
            <div>
              <h2>Infrastructure Health</h2>
              <p className="soc-dash-panel-sub">Independent read-only service states (Docker socket disabled in API).</p>
            </div>
            <HardDrive size={16} aria-hidden="true" style={{ color: 'var(--ds-text-muted)' }} />
          </div>
          <div className="soc-dash-list">
            {infraRows.map((row) => {
              const badge = stateToBadge(row.item.state);
              return (
                <div key={row.name} className="soc-dash-row" style={{ cursor: 'default' }}>
                  <div className="soc-dash-row-top">
                    <span style={{ fontWeight: 600, color: 'var(--ds-text-primary)' }}>{row.name}</span>
                    <SeverityBadge label={badge.label} variant={badge.variant} />
                  </div>
                  <div className="soc-dash-row-meta">
                    <span>{sanitizeTelemetryText(row.detail)}</span>
                  </div>
                </div>
              );
            })}
            {!infra && !loading && (
              <p className="soc-dash-panel-sub">Infrastructure health unavailable.</p>
            )}
          </div>
        </section>

        {/* C. Network and Isolation */}
        <section className="soc-dash-panel soc-col-6" aria-label="Network and Isolation">
          <div className="soc-dash-panel-head">
            <div>
              <h2>Network &amp; Isolation</h2>
              <p className="soc-dash-panel-sub">Private Tailscale Serve posture, exposure checks, and attribution limits.</p>
            </div>
            <Network size={16} aria-hidden="true" style={{ color: 'var(--ds-text-muted)' }} />
          </div>
          {net ? (
            <dl className="soc-health-dl">
              <div>
                <dt>Listener Binding</dt>
                <dd className="mono">{sanitizeTelemetryText(net.listener_binding)}</dd>
              </div>
              <div>
                <dt>VPN State</dt>
                <dd>{sanitizeTelemetryText(net.vpn.state)}</dd>
              </div>
              <div>
                <dt>Private Forwarding</dt>
                <dd>{net.private_forwarding.tailnet_only ? 'Tailnet-only TCP 2222' : sanitizeTelemetryText(net.private_forwarding.state)}</dd>
              </div>
              <div>
                <dt>Admin Exposure</dt>
                <dd>{net.exposure_warnings.length > 0 ? `Exposed: ${net.exposure_warnings.join(', ')}` : 'None detected (5173/8001/11434 private)'}</dd>
              </div>
              <div>
                <dt>Remote Verification</dt>
                <dd>Pending manual second-device check</dd>
              </div>
              <div>
                <dt>Source Attribution</dt>
                <dd>{sanitizeTelemetryText(net.source_ip_limitation)}</dd>
              </div>
            </dl>
          ) : (
            <p className="soc-dash-panel-sub">{loading ? 'Loading network diagnostics…' : 'Network diagnostics unavailable.'}</p>
          )}
        </section>

        {/* D. Diagnostics & Recent Events */}
        <section className="soc-dash-panel soc-col-6" aria-label="Service Diagnostics">
          <div className="soc-dash-panel-head">
            <div>
              <h2>Diagnostics &amp; Guidance</h2>
              <p className="soc-dash-panel-sub">Detected service issues and operator remediation steps.</p>
            </div>
            <AlertTriangle size={16} aria-hidden="true" style={{ color: 'var(--ds-text-muted)' }} />
          </div>
          {diag ? (
            diag.issues.length === 0 ? (
              <p className="soc-dash-panel-sub" style={{ color: 'var(--ds-success)' }}>
                All monitored services healthy.
              </p>
            ) : (
              <div className="soc-dash-list">
                {diag.issues.map((issue) => (
                  <div key={issue.service} className="soc-dash-row" style={{ cursor: 'default' }}>
                    <div className="soc-dash-row-top">
                      <span style={{ fontWeight: 600 }}>{issue.service}</span>
                      <SeverityBadge label={issue.state.toUpperCase()} variant={stateToBadge(issue.state).variant} />
                    </div>
                    <div className="soc-dash-row-meta">
                      <span>{issue.guidance}</span>
                    </div>
                  </div>
                ))}
              </div>
            )
          ) : (
            <p className="soc-dash-panel-sub">{loading ? 'Checking diagnostics…' : 'Diagnostics unavailable.'}</p>
          )}
        </section>

        <section className="soc-dash-panel soc-col-6" aria-label="Recent Honeypot Events">
          <div className="soc-dash-panel-head">
            <div>
              <h2>Recent Events</h2>
              <p className="soc-dash-panel-sub">Latest recorded events (click a session ID to inspect evidence).</p>
            </div>
            <Database size={16} aria-hidden="true" style={{ color: 'var(--ds-text-muted)' }} />
          </div>
          <div className="soc-dash-list">
            {(tel?.recent_events ?? []).map((ev) => (
              <button
                key={ev.id}
                type="button"
                className="soc-dash-row"
                onClick={() =>
                  onInspectSession({
                    id: ev.id,
                    event_id: String(ev.id),
                    session_id: ev.session_id,
                    timestamp: ev.timestamp,
                    event_type: ev.event_type,
                    source_ip: ev.source_ip || '',
                    source_port: ev.source_port ?? 0,
                    sensor: ev.sensor || '',
                    created_at: ev.timestamp,
                  })
                }
              >
                <div className="soc-dash-row-top">
                  <span className="mono" style={{ fontWeight: 600 }}>{sanitizeTelemetryText(ev.event_type)}</span>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>{workspaceTime(ev.timestamp)}</span>
                </div>
                <div className="soc-dash-row-meta">
                  <span className="mono">{sanitizeTelemetryText(ev.session_id)}</span>
                  <span className="mono">{sanitizeTelemetryText(ev.source_ip, '—')}</span>
                </div>
              </button>
            ))}
            {tel && tel.recent_events.length === 0 && (
              <p className="soc-dash-panel-sub">No events recorded yet (quiet telemetry).</p>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
