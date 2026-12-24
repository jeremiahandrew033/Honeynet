import React, { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, Download, X } from 'lucide-react';
import {
  CopyButton,
  SearchInput,
  SeverityBadge,
  TableSkeleton,
} from './TablePrimitives';
import {
  formatUtcTimestamp,
  sanitizeTelemetryText,
} from './tableUtils';
import type { AttackerSummary } from './types';

type AttackerSort = 'session_count' | 'total_login_attempts' | 'total_commands' | 'total_downloads' | 'max_ml_score' | 'last_seen';

interface AttackersTableViewProps {
  attackers: AttackerSummary[];
  loading: boolean;
  lastSync: string;
  syncError: boolean;
  canExport: boolean;
  searchIp: string;
  onChangeSearchIp: (val: string) => void;
  onExportCsv: () => void;
  onDrillDownIp: (ip: string) => void;
}

export const AttackersTableView: React.FC<AttackersTableViewProps> = React.memo(({
  attackers,
  loading,
  lastSync,
  syncError,
  canExport,
  searchIp,
  onChangeSearchIp,
  onExportCsv,
  onDrillDownIp,
}) => {
  const [sortField, setSortField] = useState<AttackerSort>('total_login_attempts');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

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
    const list = attackers.filter((a) => !q || (a.source_ip || '').toLowerCase().includes(q));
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
  }, [attackers, searchIp, sortField, sortDir]);

  const initialLoading = !lastSync && loading && attackers.length === 0;
  const renderSortIcon = (f: AttackerSort) => (sortField !== f ? null : sortDir === 'asc' ? <ArrowUp size={12} /> : <ArrowDown size={12} />);
  const ariaSort = (f: AttackerSort): 'ascending' | 'descending' | 'none' =>
    sortField !== f ? 'none' : sortDir === 'asc' ? 'ascending' : 'descending';

  return (
    <div>
      <div className="soc-page-header">
        <div>
          <h1 className="soc-title">Observed Source IPs &amp; Activity Profiles</h1>
          <p className="soc-subtitle">
            Aggregated honeypot interactions grouped by observed origin IP (observation summary, not confirmed attribution)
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
            <SearchInput
              value={searchIp}
              onChange={onChangeSearchIp}
              placeholder="Filter observed origin IPs…"
              ariaLabel="Filter attackers by source IP"
            />
          </div>
          <span className="soc-toolbar-meta">
            Showing {filteredAndSorted.length} of {attackers.length} observed source profiles
          </span>
        </div>

        {searchIp.trim() && (
          <div className="soc-chip-bar">
            <span className="soc-filter-chip">
              <span>Origin IP: {sanitizeTelemetryText(searchIp.trim())}</span>
              <button type="button" aria-label="Clear IP filter" onClick={() => onChangeSearchIp('')}>
                <X size={12} />
              </button>
            </span>
          </div>
        )}
      </div>

      <div className="soc-ent-panel">
        <div className="soc-ent-scroll">
          <table className="soc-ent-table">
            <thead>
              <tr>
                <th>Observed Source IP</th>
                <th aria-sort={ariaSort('session_count')} className="num">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('session_count')}>
                    <span>Sessions</span>{renderSortIcon('session_count')}
                  </button>
                </th>
                <th aria-sort={ariaSort('total_login_attempts')} className="num">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('total_login_attempts')}>
                    <span>Auth Probes</span>{renderSortIcon('total_login_attempts')}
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
                <th>Flagged Session</th>
                <th aria-sort={ariaSort('max_ml_score')} className="num soc-hide-tablet">
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('max_ml_score')}>
                    <span>Max Uncal. Score</span>{renderSortIcon('max_ml_score')}
                  </button>
                </th>
                <th className="soc-hide-tablet">First Seen (UTC)</th>
                <th aria-sort={ariaSort('last_seen')}>
                  <button type="button" className="soc-sort-btn" onClick={() => handleSort('last_seen')}>
                    <span>Last Seen (UTC)</span>{renderSortIcon('last_seen')}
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
                      : searchIp.trim()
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
                            onClick={() => onDrillDownIp(att.source_ip)}
                            title="View events from this origin IP"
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
                          label={att.has_malicious ? 'Flagged' : 'None'}
                          variant={att.has_malicious ? 'critical' : 'neutral'}
                        />
                      </td>
                      <td className="mono num soc-hide-tablet">
                        {att.max_ml_score !== null ? att.max_ml_score.toFixed(4) : 'N/A'}
                      </td>
                      <td className="mono soc-hide-tablet" style={{ color: 'var(--ds-text-secondary)', whiteSpace: 'nowrap' }}>
                        {formatUtcTimestamp(att.first_seen)}
                      </td>
                      <td className="mono" style={{ color: 'var(--ds-text-secondary)', whiteSpace: 'nowrap' }}>
                        {formatUtcTimestamp(att.last_seen)}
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
