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

export interface SessionDetail {
  session: SessionRecord;
  events: LiveEvent[];
  attack_mapping?: AttackMapping;
}
