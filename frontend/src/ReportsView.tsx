import React, { useCallback, useEffect, useState } from 'react';
import { Download, FileText, Plus, Trash2 } from 'lucide-react';
import { createReport, deleteReport, listReports, reportDownloadUrl } from './api';
import { SeverityBadge } from './TablePrimitives';
import { workspaceTime } from './sessionTelemetry';
import { sanitizeTelemetryText } from './tableUtils';

interface ReportRow {
  id: string;
  report_type: string;
  format: string;
  title: string;
  timezone: string;
  sha256: string;
  size_bytes: number;
  status: string;
  created_at: string;
}

export const ReportsView: React.FC = () => {
  const [reports, setReports] = useState<ReportRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState('');
  const [reportType, setReportType] = useState('daily');
  const [format, setFormat] = useState('pdf');
  const [targetId, setTargetId] = useState('');
  const [useAi, setUseAi] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      setReports(await listReports());
    } catch {
      setError('Unable to load reports.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setError('');
    try {
      await createReport({
        report_type: reportType,
        format,
        target_id: targetId.trim() || undefined,
        timezone: 'UTC',
        use_ai: useAi,
      });
      await refresh();
    } catch {
      setError('Report generation failed.');
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async (id: string) => {
    await deleteReport(id);
    await refresh();
  };

  return (
    <div className="soc-dash">
      <header className="soc-dash-header">
        <div>
          <h1 className="soc-dash-title">Security Reports</h1>
          <p className="soc-dash-subtitle">
            Generate deterministic PDF, CSV, and JSON investigation reports with SHA-256 integrity checksums.
          </p>
        </div>
      </header>

      {error && <div className="workspace-notice" role="alert">{error}</div>}

      <form className="soc-toolbar-card" onSubmit={(e) => void handleGenerate(e)}>
        <div className="soc-toolbar-row">
          <div className="soc-toolbar-controls">
            <select className="soc-select" aria-label="Report type" value={reportType} onChange={(e) => setReportType(e.target.value)}>
              <option value="daily">Daily Summary (24h)</option>
              <option value="weekly">Weekly Summary (7d)</option>
              <option value="session">Session Report</option>
              <option value="incident">Incident Report</option>
              <option value="source">Source Activity Report</option>
              <option value="custom">Custom Report</option>
            </select>
            <select className="soc-select" aria-label="Export format" value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="pdf">PDF (A4)</option>
              <option value="csv">CSV</option>
              <option value="json">JSON</option>
            </select>
            <input
              className="soc-input"
              type="text"
              placeholder="Optional Session / Alert / IP…"
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
            />
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
              <input type="checkbox" checked={useAi} onChange={(e) => setUseAi(e.target.checked)} />
              Include local AI summary
            </label>
          </div>
          <button type="submit" className="viewer-button primary" disabled={creating}>
            <Plus size={14} />
            <span>{creating ? 'Generating…' : 'Generate Report'}</span>
          </button>
        </div>
      </form>

      <div className="soc-ent-panel">
        <div className="soc-ent-scroll">
          <table className="soc-ent-table" aria-label="Generated reports">
            <thead>
              <tr>
                <th>Report</th>
                <th>Type</th>
                <th>Format</th>
                <th>SHA-256</th>
                <th>Created (UTC)</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {!loading && reports.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ padding: 24, textAlign: 'center', color: 'var(--ds-text-muted)' }}>
                    No reports generated yet.
                  </td>
                </tr>
              ) : (
                reports.map((r) => (
                  <tr key={r.id} className="soc-ent-row">
                    <td>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <FileText size={14} />
                        <strong>{sanitizeTelemetryText(r.title)}</strong>
                      </span>
                    </td>
                    <td className="mono">{r.report_type}</td>
                    <td><SeverityBadge label={r.format.toUpperCase()} variant="neutral" /></td>
                    <td className="mono" style={{ fontSize: 11 }}>{r.sha256.slice(0, 16)}…</td>
                    <td className="mono">{workspaceTime(r.created_at)}</td>
                    <td>
                      <div style={{ display: 'inline-flex', gap: 6 }}>
                        <a className="viewer-button" href={reportDownloadUrl(r.id)} download>
                          <Download size={13} /> Download
                        </a>
                        <button type="button" className="tw-icon-btn" onClick={() => void handleDelete(r.id)} aria-label={`Delete ${r.id}`}>
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
