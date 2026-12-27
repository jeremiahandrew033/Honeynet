export interface OverviewMetrics {
  total_events: number;
  total_sessions: number;
  active_sessions: number;
  total_alerts: number;
  critical_alerts: number;
  malicious_sessions: number;
  suspicious_sessions: number;
}

export interface OverviewData {
  metrics: OverviewMetrics;
  unique_attackers: number;
  bucket_size?: number;
}

export interface TimelineBucket {
  time_bucket: string;
  session_count: number;
  malicious_count: number;
  suspicious_count: number;
  benign_count: number;
}

export interface LiveEvent {
  id: number;
  event_id: string;
  session_id: string;
  timestamp: string;
  event_type: string;
  source_ip: string;
  source_port: number;
  sensor: string;
  created_at: string;
}

export interface SessionRecord {
  session_id: string;
  sensor: string;
  start_time: string;
  end_time: string;
  source_ip: string;
  source_port: number;
  protocol: string;
  status: 'active' | 'closed';
  duration_sec: number;
  login_attempts: number;
  login_successes: number;
  commands_count: number;
  downloads_count: number;
  has_suspicious_tool: number;
  has_root_attempt: number;
  has_recon_command: number;
  predicted_label: 'BENIGN' | 'SUSPICIOUS' | 'MALICIOUS' | null;
  ml_score: number | null;
  ml_review_required?: number | null;
  ml_review_reasons?: string | null;
  updated_at: string;
}

export interface AttackerSummary {
  source_ip: string;
  session_count: number;
  total_login_attempts: number;
  total_commands: number;
  total_downloads: number;
  has_malicious: number;
  max_ml_score: number | null;
  first_seen: string;
  last_seen: string;
}

export interface EventTypeDistribution {
  event_type: string;
  count: number;
}

export interface AlertRecord {
  id: number;
  alert_type: string;
  severity: 'CRITICAL' | 'HIGH' | 'WARNING' | 'INFO';
  session_id: string;
  source_ip: string;
  fingerprint: string;
  details: string;
  timestamp: string;
  created_at: string;
}

export interface MLPerformanceData {
  available: boolean;
  disclaimer: string;
  message?: string;
  error?: string;
  hyperparameters?: Record<string, unknown>;
  feature_names?: string[];
  classification_report?: Record<string, {
    precision: number;
    recall: number;
    'f1-score': number;
    support: number;
  }>;
  trained_at?: string;
  evaluation_version?: number;
  scenario_benchmark?: { samples:number; model:{macro_f1:number;balanced_accuracy:number}; rule_baseline:{macro_f1:number;balanced_accuracy:number}; review_required:number; coverage:number; accepted_accuracy:number|null } | null;
  drift?: {status:string;samples:number;minimum_samples?:number;threshold?:number;features:{feature:string;distance:number;shift:boolean}[]};
}

export interface SystemHealthData {
  live_lab?: {
    external_log?: boolean;
    state: 'monitor_starting' | 'monitor_stale' | 'monitor_error' | 'no_heartbeat' |
      'no_log' | 'waiting' | 'invalid_time' | 'quiet' | 'recent';
    monitor: 'starting' | 'running' | 'stale' | 'error';
    event_at: string | null;
    ingested_at: string | null;
  };
  database: {
    status: string;
    component: string;
    details: Record<string, unknown>;
  };
  hmac_key: {
    status: string;
    component: string;
  };
  ml_model: {
    status: string;
    component: string;
    metadata_status: string;
  };
  ingestion: {
    status: string;
    component: string;
    watermark_offset: string | null;
    last_synced?: string;
    age_seconds?: number | null;
  };
  container: {
    status: string;
    component: string;
    note: string;
  };
}


export interface AttackCandidate {
  technique_id: string;
  technique_name: string;
  tactic: string;
  tactic_id: string;
  mapping_status: 'candidate';
  observation: string;
  rationale: string;
  ruleset_version: string;
  reference: string;
  evidence: {raw_event_id: number; event_type: string; feature?: string}[];
  evidence_sample_truncated: boolean;
}

export interface AttackMapping {
  review?: { session: string; revision: string; enabled: boolean };
  sample_truncated?: boolean;
  ruleset_version: string;
  scope: string;
  disclaimer: string;
  candidates: AttackCandidate[];
}

export interface SessionClientMetadata {
  client_version: string | null;
  hassh: string | null;
  file_downloads: number;
  file_download_failures: number;
  file_uploads: number;
}

export interface TimeWindowFilter {
  range: '15m' | '1h' | '6h' | '24h' | '7d' | string;
  from: string;
  to: string;
}

export interface SessionDetail {
  session: SessionRecord;
  events: LiveEvent[];
  total_events?: number;
  has_more?: boolean;
  client_metadata?: SessionClientMetadata;
  attack_mapping?: AttackMapping;
}

export interface SourceIntelligenceProfile {
  source_ip: string;
  attribution: { address: string; attribution: string; note: string };
  first_seen: string | null;
  last_seen: string | null;
  session_count: number;
  active_sessions: number;
  closed_sessions: number;
  auth_stats: { attempts: number; successes: number; root_sessions: number };
  command_categories: Record<string, number>;
  file_transfers: { downloads: number; download_failures: number; uploads: number };
  techniques: Record<string, number>;
  ml_distribution: Record<string, number>;
  alerts: Array<{ id: number; alert_type: string; severity: string; session_id: string; timestamp: string }>;
  disclaimer: string;
}

export interface HistoricalSimilarSession {
  session_id: string;
  similarity_score: number;
  start_time: string | null;
  status: string;
  matching_features: string[];
  differences: string[];
  alerts: Array<{ id: number; alert_type: string; severity: string }>;
  evidence_ids: number[];
  techniques: string[];
}

export interface HistoricalCorrelationData {
  session_id: string;
  status: 'ok' | 'empty' | 'insufficient_evidence' | 'not_found';
  similar_sessions: HistoricalSimilarSession[];
  disclaimer: string;
}

export interface ControlCenterStatusItem {
  state: string;
  status?: string;
  detail?: string;
  note?: string;
  binding?: string;
  last_synced?: string | null;
  log_state?: string;
  tailscale_ips?: string[];
  target?: string;
  tailnet_only?: boolean;
}

export interface ControlCenterData {
  demo_mode: boolean;
  infrastructure: {
    docker: ControlCenterStatusItem;
    cowrie_container: ControlCenterStatusItem;
    ssh_listener: ControlCenterStatusItem;
    vpn: ControlCenterStatusItem;
    private_forwarding: ControlCenterStatusItem;
    database: ControlCenterStatusItem;
    ingestion: ControlCenterStatusItem;
    ml_model: ControlCenterStatusItem;
    local_ai: ControlCenterStatusItem;
  };
  telemetry: {
    metric_window: string;
    active_sessions: number;
    total_sessions: number;
    failed_logins: number;
    command_activity: number;
    file_transfers: number;
    unique_observed_ips: number;
    last_recorded_activity: string | null;
    recent_events: Array<{
      id: number;
      session_id: string;
      timestamp: string;
      event_type: string;
      source_ip: string | null;
      source_port: number | null;
      sensor: string | null;
    }>;
  };
  network: {
    listener_binding: string;
    vpn: ControlCenterStatusItem;
    private_forwarding: ControlCenterStatusItem;
    exposure_warnings: string[];
    source_ip_limitation: string;
    remote_verification_status: string;
  };
  diagnostics: {
    checked_at: string;
    issues: Array<{ service: string; state: string; guidance: string }>;
  };
}
