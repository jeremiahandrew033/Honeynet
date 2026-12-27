import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Eye,
  FileCheck2,
  FileSpreadsheet,
  FileText,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  createReport,
  deleteReport,
  downloadReport,
  fetchAlerts,
  fetchAttackers,
  fetchSessions,
  listReports,
  previewReport,
  type ReportPreviewPayload,
  type ReportRequestPayload,
} from './api';
import { HoneynetLogo } from './MotionPrimitives';
import { SeverityBadge } from './TablePrimitives';
import { workspaceTime } from './sessionTelemetry';
import { sanitizeTelemetryText } from './tableUtils';
import type { AlertRecord, AttackerSummary, SessionRecord } from './types';
import './ReportsView.css';

interface ReportRow {
  id: string;
  report_type: string;
  format: string;
  title: string;
  date_from?: string | null;
  date_to?: string | null;
  target_id?: string | null;
  timezone: string;
  sha256: string;
  size_bytes: number;
  status: string;
  created_at: string;
}

type ExportLifecycleState = 'idle' | 'preparing' | 'generating' | 'ready' | 'downloaded' | 'failed';
type MobileStep = 'configure' | 'preview' | 'exports';

const SECTION_OPTIONS: Array<{ id: string; label: string }> = [
  { id: 'executive_summary', label: 'Executive Summary' },
  { id: 'incident_overview', label: 'Incident & Scope Overview' },
  { id: 'activity_timeline', label: 'Activity Timeline' },
  { id: 'detection_findings', label: 'Detection & ML Findings' },
  { id: 'mitre_attack', label: 'MITRE ATT&CK Candidates' },
  { id: 'historical_correlation', label: 'Historical Correlation' },
  { id: 'local_ai', label: 'Local AI Assessment' },
  { id: 'recommendations', label: 'Defensive Guidance' },
  { id: 'evidence_integrity', label: 'Evidence Integrity' },
];

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const ReportsView: React.FC = () => {
  const [reports, setReports] = useState<ReportRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [exportState, setExportState] = useState<ExportLifecycleState>('idle');
  const [lastGeneratedReport, setLastGeneratedReport] = useState<ReportRow | null>(null);
  const [downloadedIds, setDownloadedIds] = useState<Record<string, boolean>>({});
  const [copiedShaId, setCopiedShaId] = useState<string>('');
  const [error, setError] = useState('');
  const [mobileStep, setMobileStep] = useState<MobileStep>('configure');

  // Report scope & configuration state
  const [reportType, setReportType] = useState('daily');
  const [format, setFormat] = useState('pdf');
  const [targetId, setTargetId] = useState('');
  const [start, setStart] = useState('');
  const [end, setEnd] = useState('');
  const [classificationFilter, setClassificationFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [sensorFilter, setSensorFilter] = useState('ALL');
  const [includedSections, setIncludedSections] = useState<string[]>(() =>
    SECTION_OPTIONS.map((s) => s.id),
  );
  const [useAi, setUseAi] = useState(false);

  // Target quick-pickers from real telemetry
  const [recentSessions, setRecentSessions] = useState<SessionRecord[]>([]);
  const [recentAlerts, setRecentAlerts] = useState<AlertRecord[]>([]);
  const [recentSources, setRecentSources] = useState<AttackerSummary[]>([]);

  // Live HTML preview state
  const [preview, setPreview] = useState<ReportPreviewPayload | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewNotice, setPreviewNotice] = useState('');
  const previewSeq = useRef(0);
  const historyRef = useRef<HTMLDivElement>(null);
  const configInputRef = useRef<HTMLSelectElement>(null);

  const custom = reportType === 'custom';
  const targeted = ['session', 'source', 'incident'].includes(reportType);
  const supportsAi = reportType === 'session' || reportType === 'incident';
  const creating = exportState === 'preparing' || exportState === 'generating';

  const availableSensors = useMemo(() => {
    const set = new Set<string>();
    for (const s of recentSessions) {
      if (s.sensor) set.add(s.sensor);
    }
    return Array.from(set).sort();
  }, [recentSessions]);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      setReports(await listReports());
    } catch {
      setError('Unable to load generated reports.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    void Promise.allSettled([
      fetchSessions({ limit: 12 }),
      fetchAlerts({ limit: 12 }),
      fetchAttackers(),
    ]).then(([sessRes, alertRes, srcRes]) => {
      if (sessRes.status === 'fulfilled' && Array.isArray(sessRes.value)) {
        setRecentSessions(sessRes.value);
      }
      if (alertRes.status === 'fulfilled' && Array.isArray(alertRes.value)) {
        setRecentAlerts(alertRes.value);
      }
      if (srcRes.status === 'fulfilled' && Array.isArray(srcRes.value)) {
        setRecentSources(srcRes.value.slice(0, 12));
      }
    });
  }, [refresh]);

  const buildPayload = useCallback((): ReportRequestPayload | null => {
    if (targeted && !targetId.trim()) return null;
    if (custom && (!start || !end || start >= end)) return null;
    return {
      report_type: reportType,
      format,
      target_id: targeted ? targetId.trim() : undefined,
      date_from: custom ? `${start.replace(/Z$/i, '')}Z` : undefined,
      date_to: custom ? `${end.replace(/Z$/i, '')}Z` : undefined,
      timezone: 'UTC',
      use_ai: supportsAi && useAi,
      classification_filter: classificationFilter !== 'ALL' ? classificationFilter : undefined,
      severity_filter: severityFilter !== 'ALL' ? severityFilter : undefined,
      sensor_filter: sensorFilter !== 'ALL' ? sensorFilter : undefined,
      included_sections: includedSections.length > 0 ? includedSections : SECTION_OPTIONS.map((s) => s.id),
    };
  }, [
    classificationFilter,
    custom,
    end,
    format,
    includedSections,
    reportType,
    sensorFilter,
    severityFilter,
    start,
    supportsAi,
    targetId,
    targeted,
    useAi,
  ]);

  const loadPreview = useCallback(async () => {
    const reqPayload = buildPayload();
    if (!reqPayload) {
      setPreview(null);
      setPreviewNotice(
        targeted
          ? `Select or enter an existing ${reportType === 'session' ? 'Session ID' : reportType === 'incident' ? 'Alert ID' : 'Observed Source IP'} to preview scoped evidence.`
          : custom
            ? 'Specify a valid UTC start and exclusive end time to preview the custom window.'
            : '',
      );
      return;
    }
    const seq = ++previewSeq.current;
    setPreviewLoading(true);
    setPreviewNotice('');
    try {
      const res = await previewReport(reqPayload);
      if (seq === previewSeq.current) {
        setPreview(res);
      }
    } catch (err) {
      if (seq === previewSeq.current) {
        setPreview(null);
        setPreviewNotice(
          err instanceof Error && err.message.includes('422')
            ? 'No matching target or valid date range found for preview.'
            : 'Live preview temporarily unavailable.',
        );
      }
    } finally {
      if (seq === previewSeq.current) {
        setPreviewLoading(false);
      }
    }
  }, [buildPayload, custom, reportType, targeted]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadPreview();
    }, 180);
    return () => window.clearTimeout(timer);
  }, [loadPreview]);

  const toggleSection = (id: string) => {
    setIncludedSections((prev) => {
      if (prev.includes(id)) {
        return prev.length > 1 ? prev.filter((item) => item !== id) : prev;
      }
      return [...prev, id];
    });
  };

  const runGenerate = async () => {
    if (custom && start >= end) {
      setError('Choose an end time after the start.');
      setExportState('failed');
      return;
    }
    const reqPayload = buildPayload();
    if (!reqPayload) {
      setError(
        targeted
          ? 'Enter or select an existing investigation target.'
          : 'Complete the required report period fields.',
      );
      setExportState('failed');
      return;
    }
    setExportState('preparing');
    setError('');
    try {
      await Promise.resolve();
      setExportState('generating');
      const created = (await createReport(reqPayload)) as ReportRow;
      setLastGeneratedReport(created);
      setExportState('ready');
      await refresh();
    } catch (err) {
      setExportState('failed');
      setError(
        err instanceof Error && err.message.includes('422')
          ? 'Check the report period or choose an existing target.'
          : 'Report generation failed.',
      );
    }
  };

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    await runGenerate();
  };

  const handleDownload = async (r: ReportRow) => {
    setError('');
    try {
      await downloadReport(r.id, r.format);
      setDownloadedIds((prev) => ({ ...prev, [r.id]: true }));
      if (lastGeneratedReport?.id === r.id) {
        setExportState('downloaded');
      }
    } catch {
      setError('Report download failed.');
      setExportState('failed');
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await deleteReport(id);
      if (lastGeneratedReport?.id === id) {
        setLastGeneratedReport(null);
        setExportState('idle');
      }
      await refresh();
    } catch {
      setError('Unable to delete report.');
    }
  };

  const handleCopySha = async (id: string, sha: string) => {
    try {
      await navigator.clipboard.writeText(sha);
      setCopiedShaId(id);
      window.setTimeout(() => {
        setCopiedShaId((cur) => (cur === id ? '' : cur));
      }, 2000);
    } catch {
      setError('Clipboard unavailable. Select and copy the SHA-256 hash directly.');
    }
  };

  const activeSections = useMemo(() => new Set(includedSections), [includedSections]);

  return (
    <div className="soc-dash rep-workspace">
      <header className="soc-dash-header">
        <div>
          <h1 className="soc-dash-title">Security Reports</h1>
          <p className="soc-dash-subtitle">
            Scope verified honeypot evidence, inspect the live report preview, and export print-ready PDF, CSV, or JSON artifacts with SHA-256 checksums.
          </p>
        </div>

        <div className="soc-dash-status">
          <button
            type="button"
            className="viewer-button"
            onClick={() => {
              setMobileStep('exports');
              historyRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }}
          >
            <FileCheck2 size={14} aria-hidden="true" />
            <span>Export History ({reports.length})</span>
          </button>
          <button
            type="button"
            className="viewer-button primary"
            onClick={() => {
              setMobileStep('configure');
              configInputRef.current?.focus();
            }}
          >
            <Plus size={14} aria-hidden="true" />
            <span>Create Report</span>
          </button>
        </div>
      </header>

      {/* Workflow Progression Bar */}
      <div className="rep-workflow-bar" aria-label="Reporting workflow">
        <div className="rep-workflow-steps">
          <span className={`rep-workflow-step ${!preview ? 'active' : ''}`}>
            <span className="rep-workflow-num">1</span> Select scope
          </span>
          <span aria-hidden="true">→</span>
          <span className={`rep-workflow-step ${preview && exportState === 'idle' ? 'active' : ''}`}>
            <span className="rep-workflow-num">2</span> Review &amp; configure
          </span>
          <span aria-hidden="true">→</span>
          <span className={`rep-workflow-step ${previewLoading ? 'active' : ''}`}>
            <span className="rep-workflow-num">3</span> Preview
          </span>
          <span aria-hidden="true">→</span>
          <span className={`rep-workflow-step ${exportState !== 'idle' ? 'active' : ''}`}>
            <span className="rep-workflow-num">4</span> Export &amp; verify SHA-256
          </span>
        </div>
        <span className="mono" style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>
          Credentials &amp; raw payloads redacted · Ollama never auto-invoked
        </span>
      </div>

      {/* Mobile Step-by-Step Navigation */}
      <div className="rep-mobile-tabs" role="tablist" aria-label="Mobile report creation steps">
        <button
          type="button"
          role="tab"
          aria-selected={mobileStep === 'configure'}
          className={`rep-mobile-tab ${mobileStep === 'configure' ? 'active' : ''}`}
          onClick={() => setMobileStep('configure')}
        >
          1. Configure
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mobileStep === 'preview'}
          className={`rep-mobile-tab ${mobileStep === 'preview' ? 'active' : ''}`}
          onClick={() => setMobileStep('preview')}
        >
          2. Preview
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mobileStep === 'exports'}
          className={`rep-mobile-tab ${mobileStep === 'exports' ? 'active' : ''}`}
          onClick={() => setMobileStep('exports')}
        >
          3. Exports ({reports.length})
        </button>
      </div>

      {error && (
        <div className="workspace-notice" role="alert" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
          <span>{error}</span>
          <button type="button" className="viewer-button" onClick={() => void runGenerate()}>
            <RotateCcw size={13} /> Retry
          </button>
        </div>
      )}

      {/* Desktop Master-Detail: Left Configuration | Right Live HTML Preview */}
      <div className="rep-master-detail">
        <section
          className={`rep-config-card ${mobileStep !== 'configure' ? 'rep-panel-hidden-mobile' : ''}`}
          aria-label="Report configuration"
        >
          <div className="rep-card-head">
            <div>
              <h2>Report Scope &amp; Configuration</h2>
              <p>Only evidence-backed report types and formats are selectable.</p>
            </div>
            <ShieldCheck size={16} aria-hidden="true" style={{ color: 'var(--ds-accent)' }} />
          </div>

          <form className="rep-config-form" onSubmit={(e) => void handleGenerate(e)}>
            <div className="rep-field-group">
              <label className="rep-label">
                <span>Report category</span>
                <select
                  ref={configInputRef}
                  className="soc-select"
                  aria-label="Report type"
                  value={reportType}
                  onChange={(e) => {
                    const nextType = e.target.value;
                    setReportType(nextType);
                    setExportState('idle');
                    if (nextType === 'session' && recentSessions[0]) {
                      setTargetId(recentSessions[0].session_id);
                    } else if (nextType === 'incident' && recentAlerts[0]) {
                      setTargetId(String(recentAlerts[0].id));
                    } else if (nextType === 'source' && recentSources[0]) {
                      setTargetId(recentSources[0].source_ip);
                    } else {
                      setTargetId('');
                    }
                  }}
                >
                  <option value="daily">Threat Activity Summary (24h)</option>
                  <option value="weekly">Behavioral Analysis Summary (7d)</option>
                  <option value="session">Individual Session Report</option>
                  <option value="incident">Security Incident Report (Alert)</option>
                  <option value="source">Observed Source Activity Report</option>
                  <option value="custom">Executive &amp; Custom Period Report</option>
                </select>
              </label>
            </div>

            {custom && (
              <div className="rep-field-row">
                <label className="rep-label">
                  From (UTC)
                  <input
                    className="soc-input"
                    type="datetime-local"
                    required
                    value={start}
                    onChange={(e) => setStart(e.target.value)}
                  />
                </label>
                <label className="rep-label">
                  Until (UTC, exclusive)
                  <input
                    className="soc-input"
                    type="datetime-local"
                    required
                    value={end}
                    onChange={(e) => setEnd(e.target.value)}
                  />
                </label>
              </div>
            )}

            {targeted && (
              <div className="rep-field-group">
                <label className="rep-label">
                  {reportType === 'session'
                    ? 'Session ID'
                    : reportType === 'incident'
                      ? 'Alert ID'
                      : 'Source IP'}
                  <input
                    className="soc-input mono"
                    type="text"
                    required
                    maxLength={256}
                    placeholder={
                      reportType === 'session'
                        ? 'e.g. demo-session-01'
                        : reportType === 'incident'
                          ? 'e.g. 1'
                          : 'e.g. 192.0.2.1'
                    }
                    value={targetId}
                    onChange={(e) => setTargetId(e.target.value)}
                  />
                </label>

                {reportType === 'session' && recentSessions.length > 0 && (
                  <div className="rep-quick-picks" aria-label="Available sessions">
                    {recentSessions.slice(0, 5).map((s) => (
                      <button
                        key={s.session_id}
                        type="button"
                        className={`rep-chip-btn ${targetId === s.session_id ? 'selected' : ''}`}
                        onClick={() => setTargetId(s.session_id)}
                        title={`${s.session_id} (${s.predicted_label || 'UNCLASSIFIED'})`}
                      >
                        {s.session_id}
                      </button>
                    ))}
                  </div>
                )}

                {reportType === 'incident' && recentAlerts.length > 0 && (
                  <div className="rep-quick-picks" aria-label="Available alerts">
                    {recentAlerts.slice(0, 5).map((a) => (
                      <button
                        key={a.id}
                        type="button"
                        className={`rep-chip-btn ${targetId === String(a.id) ? 'selected' : ''}`}
                        onClick={() => setTargetId(String(a.id))}
                        title={`Alert #${a.id} · ${a.alert_type} (${a.severity})`}
                      >
                        #{a.id} · {a.severity}
                      </button>
                    ))}
                  </div>
                )}

                {reportType === 'source' && recentSources.length > 0 && (
                  <div className="rep-quick-picks" aria-label="Available sources">
                    {recentSources.slice(0, 5).map((src) => (
                      <button
                        key={src.source_ip}
                        type="button"
                        className={`rep-chip-btn ${targetId === src.source_ip ? 'selected' : ''}`}
                        onClick={() => setTargetId(src.source_ip)}
                      >
                        {src.source_ip}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="rep-field-row">
              <label className="rep-label">
                <span>Classification scope</span>
                <select
                  className="soc-select"
                  aria-label="Classification filter"
                  value={classificationFilter}
                  disabled={reportType === 'session' || reportType === 'incident'}
                  onChange={(e) => setClassificationFilter(e.target.value)}
                >
                  <option value="ALL">All classifications</option>
                  <option value="FLAGGED">Flagged (Malicious + Suspicious)</option>
                  <option value="MALICIOUS">Malicious only</option>
                  <option value="SUSPICIOUS">Suspicious only</option>
                  <option value="BENIGN">Benign only</option>
                </select>
              </label>

              <label className="rep-label">
                <span>Alert severity</span>
                <select
                  className="soc-select"
                  aria-label="Alert severity filter"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                >
                  <option value="ALL">All severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="WARNING">Warning</option>
                  <option value="INFO">Info</option>
                </select>
              </label>
            </div>

            <div className="rep-field-row">
              <label className="rep-label">
                <span>Sensor filter</span>
                <select
                  className="soc-select"
                  aria-label="Sensor filter"
                  value={sensorFilter}
                  onChange={(e) => setSensorFilter(e.target.value)}
                >
                  <option value="ALL">All monitored sensors</option>
                  {availableSensors.map((sens) => (
                    <option key={sens} value={sens}>
                      {sens}
                    </option>
                  ))}
                </select>
              </label>

              <label className="rep-label">
                <span>Export format</span>
                <select
                  className="soc-select"
                  aria-label="Export format"
                  value={format}
                  onChange={(e) => setFormat(e.target.value)}
                >
                  <option value="pdf">PDF (Print-Ready A4)</option>
                  <option value="csv">CSV (Formula-Safe)</option>
                  <option value="json">JSON (Structured)</option>
                </select>
              </label>
            </div>

            <div className="rep-field-group">
              <span className="rep-label">Included evidence sections</span>
              <div className="rep-sections-grid" role="group" aria-label="Included evidence sections">
                {SECTION_OPTIONS.map((sec) => (
                  <label key={sec.id} className="rep-section-check">
                    <input
                      type="checkbox"
                      checked={activeSections.has(sec.id)}
                      onChange={() => toggleSection(sec.id)}
                    />
                    <span>{sec.label}</span>
                  </label>
                ))}
              </div>
            </div>

            {supportsAi && (
              <label className="rep-section-check" style={{ padding: '6px 2px' }}>
                <input
                  type="checkbox"
                  checked={useAi}
                  onChange={(e) => setUseAi(e.target.checked)}
                />
                <span>
                  Include existing authorized Local AI review if available (never invokes Ollama during export)
                </span>
              </label>
            )}

            <div className="rep-export-footer">
              {exportState !== 'idle' && (
                <div className="rep-state-banner" data-state={exportState} role="status">
                  <div>
                    <strong>
                      {exportState === 'preparing' && 'Preparing report'}
                      {exportState === 'generating' && 'Generating'}
                      {exportState === 'ready' && 'Ready'}
                      {exportState === 'downloaded' && 'Downloaded'}
                      {exportState === 'failed' && 'Failed'}
                    </strong>
                    <div className="rep-hint">
                      {exportState === 'preparing' && 'Validating scope boundaries and RBAC permissions…'}
                      {exportState === 'generating' && `Rendering ${format.toUpperCase()} artifact and computing SHA-256 checksum…`}
                      {exportState === 'ready' && lastGeneratedReport && `${lastGeneratedReport.id}.${lastGeneratedReport.format} (${formatBytes(lastGeneratedReport.size_bytes)}) stored and verified.`}
                      {exportState === 'downloaded' && lastGeneratedReport && `Downloaded ${lastGeneratedReport.id}.${lastGeneratedReport.format}. Compare SHA-256 in history below.`}
                      {exportState === 'failed' && 'Export did not complete. Adjust scope or retry generation.'}
                    </div>
                  </div>
                  {exportState === 'ready' && lastGeneratedReport && (
                    <button
                      type="button"
                      className="viewer-button"
                      onClick={() => void handleDownload(lastGeneratedReport)}
                    >
                      <Download size={13} /> Download now
                    </button>
                  )}
                  {exportState === 'failed' && (
                    <button
                      type="button"
                      className="viewer-button"
                      onClick={() => void runGenerate()}
                    >
                      <RotateCcw size={13} /> Retry
                    </button>
                  )}
                </div>
              )}

              <div className="rep-export-actions">
                <button
                  type="button"
                  className="viewer-button"
                  onClick={() => {
                    setMobileStep('preview');
                    void loadPreview();
                  }}
                  disabled={previewLoading}
                >
                  <Eye size={14} aria-hidden="true" />
                  <span>{previewLoading ? 'Updating Preview…' : 'Refresh Preview'}</span>
                </button>

                <button type="submit" className="viewer-button primary" disabled={creating}>
                  {format === 'csv' ? <FileSpreadsheet size={14} /> : <Plus size={14} />}
                  <span>Generate Report</span>
                </button>
              </div>
            </div>
          </form>
        </section>

        {/* Right Panel: Readable HTML Report Scope Preview */}
        <section
          className={`rep-preview-card ${mobileStep !== 'preview' ? 'rep-panel-hidden-mobile' : ''}`}
          aria-label="Live report preview"
        >
          <div className="rep-card-head">
            <div>
              <h2>Report Scope Preview</h2>
              <p>Verify exact record counts, MITRE candidates, and redaction boundaries before exporting.</p>
            </div>
            <SeverityBadge
              label={
                format === 'pdf'
                  ? 'HTML REPRESENTATION OF FINAL PDF'
                  : `PREVIEWING ${format.toUpperCase()} SCOPE`
              }
              variant="medium"
            />
          </div>

          <div className="rep-preview-notice">
            <span>
              {format === 'pdf'
                ? 'This panel is an HTML representation of the final PDF scope. Exported PDFs render on a print-friendly white A4 layout with repeating headers and page numbers.'
                : `Exporting as ${format.toUpperCase()} serializes the exact scoped records shown below with formula-injection and credential redaction protections.`}
            </span>
            <button
              type="button"
              className="tw-icon-btn"
              onClick={() => void loadPreview()}
              aria-label="Reload report preview"
              title="Reload report preview"
            >
              <RefreshCw size={13} className={previewLoading ? 'spin' : ''} />
            </button>
          </div>

          <div className="rep-preview-body" style={{ opacity: previewLoading ? 0.65 : 1 }}>
            {!preview ? (
              <div style={{ padding: '28px 16px', textAlign: 'center', color: 'var(--ds-text-muted)', fontSize: 13 }}>
                {previewLoading
                  ? 'Loading scoped telemetry preview…'
                  : previewNotice || 'Configure a report target or time range to preview evidence.'}
              </div>
            ) : (
              <div className="rep-preview-sheet">
                <div className="rep-sheet-cover">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                    <HoneynetLogo size={28} animated={false} />
                    <div>
                      <div className="rep-sheet-kicker">
                        {sanitizeTelemetryText(preview.confidentiality || 'Honeynet SOC Confidential')}
                      </div>
                      <h3 className="rep-sheet-title">{sanitizeTelemetryText(preview.title)}</h3>
                      <div className="rep-hint">
                        Environment: {sanitizeTelemetryText(preview.environment || 'Operational Workspace')} · Timezone: {preview.timezone}
                      </div>
                    </div>
                  </div>
                  <SeverityBadge label={preview.report_type.toUpperCase()} variant="neutral" />
                </div>

                <div className="rep-sheet-meta">
                  <div className="rep-meta-cell">
                    <span>Scope / Period (UTC)</span>
                    <strong>
                      {preview.date_from && preview.date_to
                        ? `${workspaceTime(preview.date_from)} → ${workspaceTime(preview.date_to)}`
                        : sanitizeTelemetryText(preview.target_id || preview.report_type)}
                    </strong>
                  </div>
                  <div className="rep-meta-cell">
                    <span>Active Filters</span>
                    <strong>{sanitizeTelemetryText(preview.filter_summary || 'All records in scope')}</strong>
                  </div>
                  <div className="rep-meta-cell">
                    <span>Evidence Range</span>
                    <strong>{sanitizeTelemetryText(preview.evidence_integrity?.event_id_range || 'No events')}</strong>
                  </div>
                </div>

                {activeSections.has('executive_summary') && (
                  <div className="rep-sheet-section">
                    <h4>Executive Summary</h4>
                    <div className="rep-kpi-row">
                      <div className="rep-kpi-box">
                        <span>Sessions</span>
                        <strong>{preview.metrics.total_sessions ?? 0}</strong>
                      </div>
                      <div className="rep-kpi-box">
                        <span>Raw Events</span>
                        <strong>{preview.activity_timeline_total ?? 0}</strong>
                      </div>
                      <div className="rep-kpi-box">
                        <span>Commands</span>
                        <strong>{preview.metrics.command_activity ?? 0}</strong>
                      </div>
                      <div className="rep-kpi-box">
                        <span>Failed Logins</span>
                        <strong>{preview.metrics.failed_logins ?? 0}</strong>
                      </div>
                      <div className="rep-kpi-box">
                        <span>Alerts</span>
                        <strong>{preview.metrics.total_alerts ?? 0}</strong>
                      </div>
                    </div>
                    <p style={{ margin: 0, fontSize: 12.5, color: 'var(--ds-text-secondary)' }}>
                      {sanitizeTelemetryText(preview.executive_summary)}
                    </p>
                    {preview.classification_distribution && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                        <SeverityBadge label={`Malicious: ${preview.classification_distribution.MALICIOUS ?? 0}`} variant="critical" />
                        <SeverityBadge label={`Suspicious: ${preview.classification_distribution.SUSPICIOUS ?? 0}`} variant="medium" />
                        <SeverityBadge label={`Benign: ${preview.classification_distribution.BENIGN ?? 0}`} variant="low" />
                        <SeverityBadge label={`Unclassified: ${preview.classification_distribution.UNCLASSIFIED ?? 0}`} variant="neutral" />
                      </div>
                    )}
                  </div>
                )}

                {activeSections.has('incident_overview') && preview.incident_overview && (
                  <div className="rep-sheet-section">
                    <h4>Incident &amp; Scope Overview</h4>
                    {typeof preview.incident_overview.session_id === 'string' ? (
                      <div className="rep-sheet-meta">
                        <div className="rep-meta-cell">
                          <span>Session ID</span>
                          <strong>{sanitizeTelemetryText(String(preview.incident_overview.session_id))}</strong>
                        </div>
                        <div className="rep-meta-cell">
                          <span>Observed Source</span>
                          <strong>
                            {sanitizeTelemetryText(String(preview.incident_overview.observed_source || '—'))} (
                            {sanitizeTelemetryText(String(preview.incident_overview.source_attribution || 'unverified'))})
                          </strong>
                        </div>
                        <div className="rep-meta-cell">
                          <span>Sensor &amp; Status</span>
                          <strong>
                            {sanitizeTelemetryText(String(preview.incident_overview.sensor || 'default'))} ·{' '}
                            {sanitizeTelemetryText(String(preview.incident_overview.status || 'closed')).toUpperCase()}
                          </strong>
                        </div>
                      </div>
                    ) : (
                      <p style={{ margin: 0, fontSize: 12, color: 'var(--ds-text-secondary)' }}>
                        Unique observed sources: <strong className="mono">{preview.metrics.unique_observed_ips ?? 0}</strong> ·
                        Active sessions: <strong className="mono">{preview.metrics.active_sessions ?? 0}</strong>
                      </p>
                    )}
                  </div>
                )}

                {activeSections.has('activity_timeline') && (
                  <div className="rep-sheet-section">
                    <h4>
                      Activity Timeline ({preview.activity_timeline?.length ?? 0} of {preview.activity_timeline_total ?? 0} events)
                    </h4>
                    {!preview.activity_timeline || preview.activity_timeline.length === 0 ? (
                      <p style={{ margin: 0, fontSize: 12, color: 'var(--ds-text-muted)' }}>
                        No raw telemetry events recorded in this scope.
                      </p>
                    ) : (
                      <div className="soc-ent-scroll" style={{ maxHeight: 200 }}>
                        <table className="soc-ent-table" aria-label="Preview activity timeline">
                          <thead>
                            <tr>
                              <th>Event</th>
                              <th>Timestamp (UTC)</th>
                              <th>Category</th>
                              <th>Type</th>
                            </tr>
                          </thead>
                          <tbody>
                            {preview.activity_timeline.slice(0, 8).map((ev) => (
                              <tr key={ev.event_id} className="soc-ent-row">
                                <td className="mono">#{ev.event_id}</td>
                                <td className="mono">{workspaceTime(ev.timestamp)}</td>
                                <td>{sanitizeTelemetryText(ev.category)}</td>
                                <td className="mono">{sanitizeTelemetryText(ev.event_type)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}

                {activeSections.has('detection_findings') && (
                  <div className="rep-sheet-section">
                    <h4>Detection Findings</h4>
                    {preview.ml_assessment && (
                      <div style={{ fontSize: 12, color: 'var(--ds-text-secondary)' }}>
                        ML Class: <strong className="mono">{sanitizeTelemetryText(preview.ml_assessment.label || 'UNCLASSIFIED')}</strong> ·
                        Support Ratio:{' '}
                        <strong className="mono">
                          {typeof preview.ml_assessment.score === 'number'
                            ? preview.ml_assessment.score.toFixed(3)
                            : 'Unscored'}
                        </strong>{' '}
                        (Uncalibrated vote ratio)
                      </div>
                    )}
                    {preview.findings.length === 0 ? (
                      <p style={{ margin: 0, fontSize: 12, color: 'var(--ds-text-muted)' }}>
                        No alert triggers or anomaly rules matched in this scope.
                      </p>
                    ) : (
                      <ul className="rep-sheet-list">
                        {preview.findings.slice(0, 6).map((f, idx) => (
                          <li key={idx}>{sanitizeTelemetryText(f)}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {activeSections.has('mitre_attack') && (
                  <div className="rep-sheet-section">
                    <h4>MITRE ATT&amp;CK Candidates (Unconfirmed Behavior)</h4>
                    {!preview.mitre_candidates || preview.mitre_candidates.length === 0 ? (
                      <p style={{ margin: 0, fontSize: 12, color: 'var(--ds-text-muted)' }}>
                        No MITRE ATT&amp;CK technique candidates matched deterministic thresholds.
                      </p>
                    ) : (
                      <ul className="rep-sheet-list">
                        {preview.mitre_candidates.map((c) => (
                          <li key={c.technique_id}>
                            <strong className="mono">{sanitizeTelemetryText(c.technique_id)}</strong>{' '}
                            {sanitizeTelemetryText(c.technique_name)} ({sanitizeTelemetryText(c.tactic)}) —{' '}
                            <span className="mono" style={{ fontSize: 11, color: 'var(--ds-accent)' }}>
                              CANDIDATE
                            </span>{' '}
                            · {sanitizeTelemetryText(c.evidence_summary || c.observation || '')}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {activeSections.has('local_ai') && (
                  <div className="rep-sheet-section">
                    <h4>Local AI Assessment</h4>
                    <p style={{ margin: 0, fontSize: 12, color: 'var(--ds-text-secondary)' }}>
                      {preview.ai_assessment?.included && preview.ai_summary
                        ? `[Advisory — Existing Authorized Review] ${sanitizeTelemetryText(preview.ai_summary)}`
                        : sanitizeTelemetryText(
                            preview.ai_assessment?.note ||
                              'No existing authorized Local AI review included. Ollama is never invoked automatically during export.',
                          )}
                    </p>
                  </div>
                )}

                {activeSections.has('evidence_integrity') && preview.evidence_integrity && (
                  <div className="rep-sheet-section">
                    <h4>Evidence Integrity &amp; Limitations</h4>
                    <div className="rep-hint">
                      Scope Fingerprint (SHA-256):{' '}
                      <code className="mono" style={{ color: 'var(--ds-text-primary)', overflowWrap: 'anywhere' }}>
                        {preview.evidence_integrity.payload_sha256}
                      </code>
                    </div>
                    <div className="rep-hint">
                      Credentials, session tokens, MFA secrets, and raw payloads are excluded. Observed proxy/NAT IPs do not identify individuals.
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Export History & Checksum Verification Table */}
      <div
        ref={historyRef}
        className={`soc-ent-panel ${mobileStep === 'configure' || mobileStep === 'preview' ? '' : ''}`}
      >
        <div className="rep-card-head">
          <div>
            <h2>Generated Report Archive</h2>
            <p>Stored report artifacts scoped to your operator role with verifiable SHA-256 file checksums.</p>
          </div>
          <button type="button" className="viewer-button" onClick={() => void refresh()} disabled={loading}>
            <RefreshCw size={13} className={loading ? 'spin' : ''} />
            <span>Refresh</span>
          </button>
        </div>
        <div className="soc-ent-scroll">
          <table className="soc-ent-table" aria-label="Generated reports">
            <thead>
              <tr>
                <th>Report</th>
                <th>Type</th>
                <th>Format</th>
                <th>Size</th>
                <th>Status</th>
                <th>SHA-256 Checksum</th>
                <th>Created (UTC)</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {!loading && reports.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ padding: 24, textAlign: 'center', color: 'var(--ds-text-muted)' }}>
                    No reports generated yet. Configure a scope above and select Generate Report.
                  </td>
                </tr>
              ) : (
                reports.map((r) => {
                  const isDownloaded = Boolean(downloadedIds[r.id]);
                  return (
                    <tr key={r.id} className="soc-ent-row">
                      <td>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            <FileText size={14} style={{ color: 'var(--ds-accent)', flexShrink: 0 }} />
                            <strong>{sanitizeTelemetryText(r.title)}</strong>
                          </span>
                          <span className="mono" style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>
                            {sanitizeTelemetryText(r.id)}
                            {r.target_id ? ` · ${sanitizeTelemetryText(r.target_id)}` : ''}
                          </span>
                        </div>
                      </td>
                      <td className="mono">{sanitizeTelemetryText(r.report_type)}</td>
                      <td>
                        <SeverityBadge label={r.format.toUpperCase()} variant="neutral" />
                      </td>
                      <td className="mono">{formatBytes(r.size_bytes)}</td>
                      <td>
                        <SeverityBadge
                          label={isDownloaded ? 'DOWNLOADED' : (r.status || 'ready').toUpperCase()}
                          variant={isDownloaded ? 'active' : 'low'}
                        />
                      </td>
                      <td className="mono" style={{ fontSize: 11 }}>
                        <span className="rep-hash-cell" title={r.sha256}>
                          <span>{r.sha256.slice(0, 16)}…</span>
                          <button
                            type="button"
                            className="tw-icon-btn"
                            onClick={() => void handleCopySha(r.id, r.sha256)}
                            aria-label={`Copy SHA-256 for ${r.id}`}
                            title="Copy full SHA-256 checksum"
                          >
                            {copiedShaId === r.id ? <Check size={12} /> : <Copy size={12} />}
                          </button>
                        </span>
                      </td>
                      <td className="mono">{workspaceTime(r.created_at)}</td>
                      <td>
                        <div style={{ display: 'inline-flex', gap: 6 }}>
                          <button
                            type="button"
                            className="viewer-button"
                            onClick={() => void handleDownload(r)}
                          >
                            <Download size={13} /> Download
                          </button>
                          <button
                            type="button"
                            className="tw-icon-btn"
                            onClick={() => void handleDelete(r.id)}
                            aria-label={`Delete ${r.id}`}
                            title="Delete report"
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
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
};
