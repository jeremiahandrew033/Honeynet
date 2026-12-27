import { useEffect, useState } from 'react';
import { fetchMLPerformance } from './api';
import type { MLPerformanceData } from './types';

const FEATURE_DESCRIPTIONS: Record<string, string> = {
  duration_sec: 'Total recorded session duration in seconds.',
  login_attempts: 'Total authentication attempts observed in the session.',
  login_successes: 'Number of accepted authentication attempts.',
  commands_count: 'Total shell commands recorded during the session.',
  downloads_count: 'Recorded file download attempts (wget, curl, SFTP).',
  has_root_attempt: 'Binary indicator for root-level login attempts.',
  has_recon_command: 'Binary indicator for host/network discovery commands.',
  has_suspicious_tool: 'Binary indicator for external transfer or payload tooling.',
};

// Classifier benchmarks have a separate lifecycle from live event collection.
export default function ClassifierView({ onRetry }: { onRetry: () => void }) {
  const [mlFailed, setMlFailed] = useState(false);
  const [mlData, setMlData] = useState<MLPerformanceData | null>(null);

  useEffect(() => {
    let active = true;
    fetchMLPerformance().then(data => {
      if (active) setMlData(data);
    }).catch(() => {
      if (active) setMlFailed(true);
    });
    return () => { active = false; };
  }, []);

  return (
    <div>
      <div className="soc-page-header">
        <h1 className="soc-title">Machine Learning Architecture & Benchmark</h1>
        <p className="soc-subtitle">Model specifications, exact 8-feature vector sequence, and synthetic evaluation metrics</p>
      </div>

      <div className="soc-banner">
        <div>
          <div className="soc-banner-title">SYNTHETIC BENCHMARK DISCLAIMER</div>
          <div className="soc-banner-desc">
            All metrics displayed on this page are generated from simulated / synthetic distributions.
            They <strong>MUST NOT</strong> be cited or interpreted as real-world detection efficacy or operational security guarantees.
            Model predictions represent uncalibrated heuristic scores (tree vote ratios).
          </div>
        </div>
      </div>

      {mlFailed ? (
        <div className="workspace-notice" role="status">
          <span>Could not load classifier metrics.</span>
          <button type="button" className="viewer-button" onClick={onRetry}>Retry metrics</button>
        </div>
      ) : !mlData ? <p role="status">Loading classifier metrics…</p> : mlData.available ? (
        <>
          <div className="soc-grid-equal">
            <div className="soc-panel">
              <div className="soc-panel-header">
                <span className="soc-panel-title">Model Hyperparameters</span>
                <span className="soc-panel-meta">CONFIGURED SPECS</span>
              </div>
              <pre className="mono" style={{ fontSize: '11.5px', color: 'var(--ds-text-primary)', background: 'var(--ds-bg)', border: '1px solid var(--ds-border)', padding: 12, borderRadius: 6, overflowX: 'auto' }}>
                {JSON.stringify(mlData.hyperparameters, null, 2)}
              </pre>
            </div>

            <div className="soc-panel">
              <div className="soc-panel-header">
                <span className="soc-panel-title">Exact Feature Sequence (8 Features)</span>
                <span className="soc-panel-meta">FEATURE VECTOR ORDER</span>
              </div>
              <div className="soc-table-wrapper">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Index</th>
                      <th>Feature Name</th>
                      <th>Meaning</th>
                    </tr>
                  </thead>
                  <tbody>
                    {mlData.feature_names?.map((f, i) => (
                      <tr key={f}>
                        <td className="mono">{i + 1}</td>
                        <td className="mono" style={{ color: 'var(--ds-accent-hover)' }}>{f}</td>
                        <td style={{ fontSize: 12, color: 'var(--ds-text-secondary)' }}>{FEATURE_DESCRIPTIONS[f] ?? 'Session telemetry feature'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div className="soc-panel">
            <div className="soc-panel-header">
              <span className="soc-panel-title">Synthetic Benchmark Classification Report</span>
              <span className="soc-panel-meta">SIMULATED EVALUATION ONLY</span>
            </div>
            {mlData.classification_report && Object.keys(mlData.classification_report).length > 0 ? (
              <div className="soc-table-wrapper">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Class</th>
                      <th>Precision</th>
                      <th>Recall</th>
                      <th>F1-Score</th>
                      <th>Support</th>
                    </tr>
                  </thead>
                  <tbody>
                    {['BENIGN', 'SUSPICIOUS', 'MALICIOUS'].map((cls) => {
                      const rep = mlData.classification_report?.[cls];
                      if (!rep) return null;
                      return (
                        <tr key={cls}>
                          <td style={{ fontWeight: 600 }}>{cls}</td>
                          <td className="mono">{rep.precision.toFixed(3)}</td>
                          <td className="mono">{rep.recall.toFixed(3)}</td>
                          <td className="mono">{rep['f1-score'].toFixed(3)}</td>
                          <td className="mono">{rep.support}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="soc-empty">Report data not recorded</div>
            )}
          </div>
          <div className="soc-panel" style={{padding:16}}>
            <h2>Independent synthetic scenario check</h2>
            <p className="soc-subtitle">Hand-authored scenario families, not independently verified real-world labels. Model scores are uncalibrated.</p>
            {mlData.scenario_benchmark ? <div className="soc-table-wrapper"><table className="soc-table"><thead><tr><th>Method</th><th>Macro F1</th><th>Balanced accuracy</th></tr></thead><tbody><tr><td>Random Forest</td><td>{mlData.scenario_benchmark.model.macro_f1.toFixed(3)}</td><td>{mlData.scenario_benchmark.model.balanced_accuracy.toFixed(3)}</td></tr><tr><td>Fixed rule baseline</td><td>{mlData.scenario_benchmark.rule_baseline.macro_f1.toFixed(3)}</td><td>{mlData.scenario_benchmark.rule_baseline.balanced_accuracy.toFixed(3)}</td></tr></tbody></table><p>{mlData.scenario_benchmark.review_required} of {mlData.scenario_benchmark.samples} synthetic examples require review. This small stress set is not an accuracy estimate.</p></div> : <p>Retrain a signed V2 model to generate the scenario report.</p>}
          </div>
          <div className="soc-panel" style={{padding:16}}>
            <h2>Feature distribution monitoring</h2>
            <p className="soc-subtitle">Recent closed sessions compared with signed synthetic training distributions. Shift is not proof of model accuracy loss or malicious activity.</p>
            {mlData.drift && <p>{mlData.drift.status.replaceAll('_',' ')} · {mlData.drift.samples} sessions</p>}
            {!!mlData.drift?.features.length && <div className="soc-table-wrapper"><table className="soc-table"><thead><tr><th>Feature</th><th>Total variation distance</th><th>Review</th></tr></thead><tbody>{mlData.drift.features.map(f=><tr key={f.feature}><td>{f.feature}</td><td>{f.distance.toFixed(3)}</td><td>{f.shift?'Shift observed':'Below threshold'}</td></tr>)}</tbody></table></div>}
          </div>
        </>
      ) : (
        <div className="soc-empty">
          <div className="soc-empty-title">Model Metadata Unavailable</div>
          <div className="soc-empty-sub">No verified model report is available. Check System Health or train a signed model.</div>
        </div>
      )}
    </div>
  );
}
