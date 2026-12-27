import React, { useEffect, useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, Download, X } from 'lucide-react';
import { fetchAttackerProfile, fetchAttackers } from './api';
import {
  CopyButton,
  SearchInput,
  SeverityBadge,
  TableSkeleton,
} from './TablePrimitives';
import { sanitizeTelemetryText } from './tableUtils';
import { SessionQueue, ModelScore } from './SessionQueue';
import { indicators } from './threatAnalytics';
import { TableTime } from './InvestigationControls';
import { workspaceTime } from './sessionTelemetry';
import type { AttackerSummary, SessionRecord, SourceIntelligenceProfile, TimeWindowFilter } from './types';

function classifyAddressScope(ip: string | null | undefined): string {
  if (!ip) return 'Attribution unavailable';
  if (ip === '127.0.0.1' || ip === '::1') return 'Loopback';
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip) || ip.startsWith('10.') || ip.startsWith('192.168.')) {
    return 'Private network';
  }
  return 'Public address';
}

type AttackerSort = 'session_count' | 'total_login_attempts' | 'total_commands' | 'total_downloads' | 'max_ml_score' | 'last_seen';

interface AttackersTableViewProps {
  demo: boolean;
  attackers: AttackerSummary[];
  sessions: SessionRecord[];
  onInspect: (id: string) => void;
  loading: boolean;
  lastSync: string;
  syncError: boolean;
  canExport: boolean;
  searchIp: string;
  onChangeSearchIp: (val: string) => void;
  timeWindow?: TimeWindowFilter | null;
  onClearTimeWindow?: () => void;
  onExportCsv: () => void;
  onDrillDownIp: (ip: string) => void;
}

export const AttackersTableView: React.FC<AttackersTableViewProps> = React.memo(({
  demo,
  attackers,
  sessions,
  onInspect,
  loading,
  lastSync,
  syncError,
  canExport,
  searchIp,
  onChangeSearchIp,
  timeWindow,
  onClearTimeWindow,
  onExportCsv,
  onDrillDownIp,
}) => {
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [scope, setScope] = useState('all');
  const [sortField, setSortField] = useState<AttackerSort>('total_login_attempts');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [windowedAttackers, setWindowedAttackers] = useState<AttackerSummary[] | null>(null);

  useEffect(() => {
    if (!timeWindow) return;
    let active = true;
    fetchAttackers({ date_from: timeWindow.from, date_to: timeWindow.to })
      .then((rows) => {
        if (active && Array.isArray(rows)) setWindowedAttackers(rows);
      })
      .catch(() => {
        if (active) setWindowedAttackers(null);
      });
    return () => {
      active = false;
    };
  }, [timeWindow, lastSync]);

  const effectiveAttackers = timeWindow && windowedAttackers ? windowedAttackers : attackers;

  const handleSort = (field: AttackerSort) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const filteredAndSorted = useMemo(() => {
    const q = searchIp.trim().toLowerCase();
    const list = effectiveAttackers.filter(a => (scope !== 'repeat' || a.session_count > 1) &&
      (scope !== 'malicious' || a.has_malicious === 1) &&
      (!q || (a.source_ip || '').toLowerCase().includes(q)));
    list.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'last_seen') {
        cmp = (a.last_seen || '').localeCompare(b.last_seen || '');
      } else if (sortField === 'max_ml_score') {
        cmp = (a.max_ml_score ?? -1) - (b.max_ml_score ?? -1);
      } else {
        cmp = (a[sortField] ?? 0) - (b[sortField] ?? 0);
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return list;
  }, [effectiveAttackers, searchIp, sortField, sortDir, scope]);

  const selected = filteredAndSorted.find(a => a.source_ip === selectedIp);
  const [profile, setProfile] = useState<SourceIntelligenceProfile | null>(null);
  const [profileLoading, setProfileLoading] = useState(false);

  useEffect(() => {
    if (!selectedIp || demo) {
      setProfile(null);
      return;
    }
    let active = true;
    setProfileLoading(true);
    fetchAttackerProfile(selectedIp)
      .then((res: SourceIntelligenceProfile) => { if (active) setProfile(res); })
      .catch(() => { if (active) setProfile(null); })
      .finally(() => { if (active) setProfileLoading(false); });
    return () => { active = false; };
  }, [selectedIp, demo]);
  const recent = selected ? sessions.filter(s => s.source_ip === selected.source_ip) : [];
  const initialLoading = !lastSync && loading && attackers.length === 0;
  const renderSortIcon = (f: AttackerSort) => (sortField !== f ? null : sortDir === 'asc' ? <ArrowUp size={12} /> : <ArrowDown size={12} />);
  const ariaSort = (f: AttackerSort): 'ascending' | 'descending' | 'none' =>
    sortField !== f ? 'none' : sortDir === 'asc' ? 'ascending' : 'descending';

  return (
    <div className="intelligence intel-sources">
      <div className="soc-page-header">
        <div>
          <h1 className="soc-title">Threat Origins</h1>
          <p className="soc-subtitle">
            Select an IP to inspect its activity across retained sessions. An observed address alone cannot identify a person.
          </p>
        </div>
        {canExport && (
          <button type="button" className="viewer-button" onClick={onExportCsv}>
            <Download size={15} />
            <span>Export CSV</span>
          </button>
        )}
      </div>

      <div className="soc-toolbar-card">
        <div className="soc-toolbar-row">
          <div className="soc-toolbar-controls">
            <select className="soc-select" aria-label="Profile type" value={scope}
              onChange={e => { setScope(e.target.value); setSelectedIp(null); }}>
              <option value="all">All sources</option>
              <option value="repeat">Repeat sources</option>
              <option value="malicious">Malicious label</option>
            </select>
            <SearchInput
              value={searchIp}
              onChange={onChangeSearchIp}
              placeholder="Filter observed origin IPs…"
              ariaLabel="Filter attackers by source IP"
            />
          </div>
          <span className="soc-toolbar-meta">
            {lastSync ? `${syncError ? 'Stale · ' : ''}${filteredAndSorted.length} of ${effectiveAttackers.length} source profiles` : syncError ? 'Profiles unavailable' : 'Loading profiles…'}
          </span>
        </div>

        {(Boolean(timeWindow) || searchIp.trim().length > 0) && (
          <div className="soc-chip-bar">
            {timeWindow && (
              <span className="soc-filter-chip">
                <span>Window: {sanitizeTelemetryText(timeWindow.range)}</span>
                {onClearTimeWindow && (
                  <button type="button" aria-label="Remove time window filter" onClick={onClearTimeWindow}>
                    <X size={12} />
                  </button>
                )}
              </span>
            )}
            {searchIp.trim() && (
              <span className="soc-filter-chip">
                <span>Origin IP: {sanitizeTelemetryText(searchIp.trim())}</span>
                <button type="button" aria-label="Clear IP filter" onClick={() => onChangeSearchIp('')}>
                  <X size={12} />
                </button>
              </span>
            )}
          </div>
        )}
      </div>

      {selected && <section className="soc-panel" aria-label="Source profile">
        <div className="soc-panel-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <h2 className="soc-panel-title mono">{sanitizeTelemetryText(selected.source_ip)}</h2>
            <SeverityBadge label={classifyAddressScope(selected.source_ip)} variant="neutral" />
          </div>
          <div className="intel-controls">
            <button className="soc-btn-refresh" type="button" onClick={() => onDrillDownIp(selected.source_ip)}>View events</button>
            <button className="soc-btn-refresh" type="button" onClick={() => setSelectedIp(null)}>Close profile</button>
          </div>
        </div>
        <dl className="intel-facts">
          <div><dt>Sessions</dt><dd>{selected.session_count}</dd></div>
          <div><dt>Login attempts</dt><dd>{selected.total_login_attempts}</dd></div>
          <div><dt>Commands</dt><dd>{selected.total_commands}</dd></div>
          <div><dt>Downloads</dt><dd>{selected.total_downloads}</dd></div>
          <div><dt>Peak class score</dt><dd><ModelScore value={selected.max_ml_score} /></dd></div>
        </dl>
        <p className="intel-muted">First start · {workspaceTime(selected.first_seen)} · Last end · {workspaceTime(selected.last_seen)}</p>
        <h3>Recent activity · {recent.length} {recent.length === 1 ? 'match' : 'matches'} across {sessions.length} loaded sessions</h3>
        {recent.length ? <>
          <p className="intel-muted">{Array.from(new Set(recent.map(s => sanitizeTelemetryText(s.protocol)))).join(', ')}
            {' · '}{indicators.map(i => i.name + ' ' + recent.filter(i.matches).length).join(' · ')}</p>
          {!demo && (
            <div style={{ margin: '10px 0 12px', padding: '10px 12px', background: 'var(--ds-surface-elevated, #161C24)', borderRadius: 6, border: '1px solid var(--ds-border, #252D38)', fontSize: 12 }}>
              {profileLoading ? (
                <span style={{ color: 'var(--ds-text-muted)' }}>Loading source intelligence…</span>
              ) : profile ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 6 }}>
                    <strong>Behavioral &amp; Attribution Profile</strong>
                    <SeverityBadge
                      label={profile.attribution.attribution === 'observed_proxy_address' ? 'Proxy / Bridge IP' : 'Observed Peer IP'}
                      variant={profile.attribution.attribution === 'observed_proxy_address' ? 'medium' : 'neutral'}
                    />
                  </div>
                  <span style={{ color: 'var(--ds-text-secondary)' }}>{profile.attribution.note}</span>
                  <div className="mono" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 14px', color: 'var(--ds-text-primary)' }}>
                    <span>Auth: {profile.auth_stats.attempts} att / {profile.auth_stats.successes} ok</span>
                    <span>Files: {profile.file_transfers.downloads} dl / {profile.file_transfers.uploads} ul</span>
                    <span>Alerts: {profile.alerts.length}</span>
                    <span>Techniques: {Object.keys(profile.techniques).join(', ') || 'None'}</span>
                    {Object.keys(profile.command_categories || {}).length > 0 && (
                      <span>Cmd categories: {Object.entries(profile.command_categories).map(([k, v]) => `${k} (${v})`).join(', ')}</span>
                    )}
                    {Object.keys(profile.ml_distribution || {}).length > 0 && (
                      <span>ML dist: {Object.entries(profile.ml_distribution).filter(([, c]) => c > 0).map(([k, c]) => `${k} ${c}`).join(' · ') || 'Unscored'}</span>
                    )}
                  </div>
                  <span style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>{profile.disclaimer}</span>
                </div>
              ) : null}
            </div>
          )}
          <SessionQueue rows={recent} onInspect={onInspect} />
        </> : <p role="status">No recent sessions from this address are in the loaded sample.</p>}
      </section>}
      <p className="intel-muted">{demo ? 'Labels are scripted examples. Demo sessions have no model scores.'
        : 'Peak score is the highest uncalibrated score for any predicted class, including benign. A malicious label means at least one session received that prediction.'}</p>
      <div className="soc-ent-panel">
        <div className="soc-ent-scroll">
          <table className="soc-ent-table">
            <thead>
              <tr>
                <th>Source IP</th>
                <th aria-sort={ariaSort('session_count')} className="num">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('session_count')}>
                    <span>Sessions</span>{renderSortIcon('session_count')}
                  </button>
                </th>
                <th aria-sort={ariaSort('total_login_attempts')} className="num">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('total_login_attempts')}>
                    <span>Login attempts</span>{renderSortIcon('total_login_attempts')}
                  </button>
                </th>
                <th aria-sort={ariaSort('total_commands')} className="num soc-hide-mobile">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('total_commands')}>
                    <span>Commands</span>{renderSortIcon('total_commands')}
                  </button>
                </th>
                <th aria-sort={ariaSort('total_downloads')} className="num soc-hide-tablet">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('total_downloads')}>
                    <span>Downloads</span>{renderSortIcon('total_downloads')}
                  </button>
                </th>
                <th>Malicious label</th>
                <th aria-sort={ariaSort('max_ml_score')} className="num soc-hide-tablet">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('max_ml_score')}>
                    <span>Peak score</span>{renderSortIcon('max_ml_score')}
                  </button>
                </th>
                <th className="soc-hide-tablet">First Seen (UTC)</th>
                <th aria-sort={ariaSort('last_seen')}>
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('last_seen')}>
                    <span>Last end (UTC)</span>{renderSortIcon('last_seen')}
                  </button>
                </th>
              </tr>
            </thead>
            <tbody>
              {initialLoading ? (
                <TableSkeleton columns={9} rows={6} />
              ) : filteredAndSorted.length === 0 ? (
                <tr>
                  <td colSpan={9} style={{ padding: '28px 16px', textAlign: 'center', color: 'var(--ds-text-secondary)' }}>
                    {syncError && attackers.length === 0
                      ? 'Source IP profiles unavailable. Check backend connection.'
                      : (searchIp.trim() || scope !== 'all')
                        ? 'No observed source IPs match this filter.'
                        : 'No source IP activity recorded yet.'}
                  </td>
                </tr>
              ) : (
                filteredAndSorted.map((att) => {
                  const safeIp = sanitizeTelemetryText(att.source_ip);
                  return (
                    <tr key={att.source_ip} className="soc-ent-row">
                      <td className="mono" style={{ fontWeight: 600 }}>
                        <span className="soc-cell-inline">
                          <button
                            type="button"
                            className="session-link"
                            aria-label={`Profile for ${safeIp}`}
                            aria-expanded={selectedIp === att.source_ip}
                            onClick={() => setSelectedIp(selectedIp === att.source_ip ? null : att.source_ip)}
                            title="Inspect source profile"
                          >
                            {safeIp}
                          </button>
                          {safeIp !== '—' && <CopyButton value={safeIp} label={`IP ${safeIp}`} />}
                        </span>
                      </td>
                      <td className="mono num">{att.session_count}</td>
                      <td className="mono num">{att.total_login_attempts}</td>
                      <td className="mono num soc-hide-mobile">{att.total_commands}</td>
                      <td className="mono num soc-hide-tablet">{att.total_downloads}</td>
                      <td>
                        <SeverityBadge
                          label={att.has_malicious ? 'Yes' : 'None'}
                          variant={att.has_malicious ? 'critical' : 'neutral'}
                        />
                      </td>
                      <td className="mono num soc-hide-tablet">
                        <ModelScore value={att.max_ml_score} />
                      </td>
                      <td className="mono soc-hide-tablet" style={{ color: 'var(--ds-text-secondary)', whiteSpace: 'nowrap' }}>
                        <TableTime value={att.first_seen} />
                      </td>
                      <td className="mono" style={{ color: 'var(--ds-text-secondary)', whiteSpace: 'nowrap' }}>
                        <TableTime value={att.last_seen} />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
});
