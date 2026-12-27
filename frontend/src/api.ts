const API_BASE = '/api';
type Environment = 'normal' | 'demo';
let csrfToken: string | null = null;
let authGeneration = 0;
// Remove legacy browser-readable operational credentials on upgrade.
sessionStorage.removeItem('honeynet_token');
localStorage.removeItem('soc_token');
export function getEnvironment(): Environment {
  return standaloneDemo || sessionStorage.getItem('honeynet_environment') === 'demo' ? 'demo' : 'normal';
}
export function clearAuthState(): void {
  authGeneration += 1;
  csrfToken = null;
  sessionStorage.removeItem('honeynet_demo_token');
  sessionStorage.removeItem('honeynet_environment');
}
function route(url: string, environment: Environment = getEnvironment()) {
  return environment === 'demo' && !standaloneDemo ? url.replace(/^\/api(?=\/|$)/, '/demo-api') : url;
}
let standaloneDemo = false;
export async function discoverDemo() {
  const normal = await fetchHealth();
  standaloneDemo = normal.demo_mode === true;
  if (standaloneDemo) return normal;
  if (normal.live_lab === true) {
    if (getEnvironment() === 'demo') clearAuthState();
    return normal;
  }
  try {
    const response = await fetch('/demo-api/health', { credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(5000) });
    if (response.ok && response.headers.get('content-type')?.includes('application/json')) {
      const data = await response.json();
      if (data.demo_mode === true) return { ...data, registration_enabled: normal.registration_enabled === true };
    }
  } catch { /* Normal-only deployment. */ }
  return { demo_mode: false, demo_accounts: [], registration_enabled: normal.registration_enabled === true };
}

async function request(url: string, options: RequestInit = {}, notifyOnUnauthorized = true) {
  const environment = getEnvironment();
  const generation = authGeneration;
  const headers = new Headers(options.headers || {});
  if (environment === 'demo') {
    const token = sessionStorage.getItem('honeynet_demo_token');
    if (token) headers.set('Authorization', `Bearer ${token}`);
  } else if (csrfToken) {
    headers.set('X-CSRF-Token', csrfToken);
  }
  const res = await fetch(route(url, environment), {
    ...options, signal: options.signal ?? (!options.method || options.method==='GET' ? AbortSignal.timeout(15000) : undefined), headers, credentials: environment === 'demo' ? 'omit' : 'same-origin',
  });
  if (res.status === 401 && generation === authGeneration) {
    clearAuthState();
    if (notifyOnUnauthorized) window.dispatchEvent(new Event('honeynet-session-ended'));
  }
  if (!res.ok) throw new Error(`Request failed (HTTP ${res.status}).`);
  if (generation !== authGeneration) throw new Error('Session changed.');
  return res;
}

export async function login(payload: { username: string; password: string; totp_code?: string }, useDemo = false) {
  const environment: Environment = standaloneDemo || useDemo || ['demo_viewer', 'demo_analyst', 'demo_admin'].includes(payload.username.trim().toLowerCase()) ? 'demo' : 'normal';
  const res = await fetch(route(`${API_BASE}/auth/login`, environment), {
    credentials: environment === 'demo' ? 'omit' : 'same-origin',
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Authentication failed.' }));
    throw new Error(err.detail || 'Login failed.');
  }
  const data = await res.json();
  clearAuthState();
  sessionStorage.setItem('honeynet_environment', environment);
  if (environment === 'demo') sessionStorage.setItem('honeynet_demo_token', data.token);
  else csrfToken = data.csrf_token;
  return data;
}

export async function registerViewer(payload: { username: string; password: string }) {
  // Registration must always go to the normal API, never to the demo environment.
  const res = await fetch(`${API_BASE}/auth/register`, {
    credentials: 'omit',
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (res.status === 403) throw new Error('Account registration is disabled.');
  if (res.status === 429) throw new Error('Too many attempts. Please try again later.');
  if (res.status === 409 || res.status === 400) throw new Error('Unable to create an account with those details. Choose another username.');
  if (res.status === 422) throw new Error('Check the username and password requirements.');
  if (!res.ok) throw new Error('Unable to create your account. Please try again.');
}

export async function logout() {
  const res = await request(`${API_BASE}/auth/logout`, { method: 'POST' });
  const result = await res.json().catch(() => ({}));
  clearAuthState();
  return result;
}

export async function fetchCurrentUser() {
  const res = await request(`${API_BASE}/auth/me`, {}, false);
  const data = await res.json();
  if (getEnvironment() === 'normal') csrfToken = data.csrf_token ?? null;
  return data;
}

export async function fetchHealth() {
  const res = await fetch(`${API_BASE}/health`, { credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(10000) });
  if (!res.ok) throw new Error("Health check failed.");
  return res.json();
}

export async function fetchOverview() {
  const res = await request(`${API_BASE}/overview`);
  return res.json();
}

export interface DashboardSummaryBucket {
  bucket_start: string;
  bucket_end?: string;
  label: string;
  total: number;
  failed_logins: number;
  commands: number;
  command_failures?: number;
  command_events?: number;
  session_count?: number;
  malicious_count?: number;
  suspicious_count?: number;
  benign_count?: number;
  unclassified_count?: number;
}

export interface DashboardSummaryResponse {
  range: '15m' | '1h' | '6h' | '24h' | '7d';
  window_start: string;
  window_end: string;
  bucket_minutes: number;
  database_online?: boolean;
  window_metrics: {
    total_events: number;
    events_last_60s?: number;
    failed_logins: number;
    commands: number;
    command_failures?: number;
    command_events?: number;
    observed_sources: number;
    sessions: number;
    flagged_sessions: number;
    malicious_sessions?: number;
    suspicious_sessions?: number;
    benign_sessions?: number;
    alerts: number;
    critical_alerts: number;
  };
  point_in_time: {
    active_sessions: number;
  };
  all_time: {
    total_events: number;
    total_sessions: number;
    active_sessions: number;
    total_alerts: number;
    critical_alerts: number;
    malicious_sessions: number;
    suspicious_sessions: number;
  };
  time_buckets: DashboardSummaryBucket[];
}

export async function fetchDashboardSummary(
  range: '15m' | '1h' | '6h' | '24h' | '7d' = '24h',
): Promise<DashboardSummaryResponse> {
  const res = await request(`${API_BASE}/dashboard/summary?range=${encodeURIComponent(range)}`);
  return res.json();
}

export async function fetchTimeline(limit: number = 30) {
  const res = await request(`${API_BASE}/timeline?limit=${limit}`);
  return res.json();
}

export async function fetchEvents(params?: {
  limit?: number;
  offset?: number;
  event_type?: string;
  source_ip?: string;
  session_id?: string;
  sensor?: string;
  search?: string;
  date_from?: string;
  date_to?: string;
}) {
  const query = new URLSearchParams();
  if (params?.limit) query.set('limit', String(params.limit));
  if (params?.offset) query.set('offset', String(params.offset));
  if (params?.event_type && params.event_type !== 'ALL') query.set('event_type', params.event_type);
  if (params?.source_ip) query.set('source_ip', params.source_ip);
  if (params?.session_id) query.set('session_id', params.session_id);
  if (params?.sensor && params.sensor !== 'ALL') query.set('sensor', params.sensor);
  if (params?.search?.trim()) query.set('search', params.search.trim());
  if (params?.date_from) query.set('date_from', params.date_from);
  if (params?.date_to) query.set('date_to', params.date_to);
  const res = await request(`${API_BASE}/events?${query.toString()}`);
  return res.json();
}

export interface SessionsQueryParams {
  limit?: number;
  offset?: number;
  predicted_label?: string;
  status?: string;
  min_score?: number;
  search?: string;
  date_from?: string;
  date_to?: string;
}

function buildSessionsQuery(params?: SessionsQueryParams): URLSearchParams {
  const query = new URLSearchParams();
  if (params?.limit) query.set('limit', String(params.limit));
  if (params?.offset) query.set('offset', String(params.offset));
  if (params?.predicted_label && params.predicted_label !== 'ALL') query.set('predicted_label', params.predicted_label);
  if (params?.status && params.status !== 'ALL') query.set('status', params.status);
  if (params?.min_score && params.min_score > 0) query.set('min_score', String(params.min_score));
  if (params?.search?.trim()) query.set('search', params.search.trim());
  if (params?.date_from) query.set('date_from', params.date_from);
  if (params?.date_to) query.set('date_to', params.date_to);
  return query;
}

export async function fetchSessions(params?: SessionsQueryParams) {
  const query = buildSessionsQuery(params);
  const res = await request(`${API_BASE}/sessions?${query.toString()}`);
  return res.json();
}

export async function fetchSessionsPage(params?: SessionsQueryParams) {
  const query = buildSessionsQuery(params);
  const res = await request(`${API_BASE}/sessions?${query.toString()}`);
  const sessions = await res.json();
  const headerTotal = Number(res.headers.get('X-Total-Count'));
  return {
    sessions,
    total: Number.isFinite(headerTotal) ? headerTotal : Array.isArray(sessions) ? sessions.length : 0,
  };
}

export async function fetchSessionDetail(sessionId: string) {
  const res = await request(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}`);
  if (!res.ok) throw new Error('Session not found');
  return res.json();
}

export async function fetchSessionEventsPage(sessionId: string, limit: number = 200, offset: number = 0) {
  const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  const res = await request(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/events?${query.toString()}`);
  if (!res.ok) throw new Error('Unable to load session events');
  return res.json();
}

export interface SessionAnnotationRecord {
  id: number;
  session_id: string;
  event_id: number | null;
  kind: 'note' | 'bookmark';
  body: string;
  operator_name: string;
  created_at: string;
}

export async function fetchSessionAnnotations(sessionId: string): Promise<SessionAnnotationRecord[]> {
  const res = await request(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/annotations`);
  return res.json();
}

export async function createSessionAnnotation(
  sessionId: string,
  payload: { kind: 'note' | 'bookmark'; event_id?: number | null; body: string },
): Promise<SessionAnnotationRecord> {
  const res = await request(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/annotations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function fetchAttackers(params?: { date_from?: string; date_to?: string }) {
  const query = new URLSearchParams();
  if (params?.date_from) query.set('date_from', params.date_from);
  if (params?.date_to) query.set('date_to', params.date_to);
  const suffix = query.toString() ? `?${query.toString()}` : '';
  const res = await request(`${API_BASE}/attackers${suffix}`);
  return res.json();
}

export async function fetchEventDistribution() {
  const res = await request(`${API_BASE}/distribution`);
  return res.json();
}

export async function fetchAlerts(params?: { limit?: number; severity?: string; alert_type?: string }) {
  const query = new URLSearchParams();
  if (params?.limit) query.set('limit', String(params.limit));
  if (params?.severity && params.severity !== 'ALL') query.set('severity', params.severity);
  if (params?.alert_type && params.alert_type !== 'ALL') query.set('alert_type', params.alert_type);
  const res = await request(`${API_BASE}/alerts?${query.toString()}`);
  return res.json();
}

export async function fetchMLPerformance() {
  const res = await request(`${API_BASE}/ml-performance`);
  return res.json();
}

export async function fetchSystemHealth() {
  const res = await request(`${API_BASE}/system-health`);
  return res.json();
}

export async function fetchControlCenter(force = false) {
  const res = await request(`${API_BASE}/control-center${force ? '?force=true' : ''}`);
  return res.json();
}

export async function fetchSessionCorrelation(sessionId: string) {
  const res = await request(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/correlation`);
  return res.json();
}

export async function explainSessionCorrelation(sessionId: string) {
  const res = await request(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}/correlation/explain`, {
    method: 'POST',
  });
  return res.json();
}

export async function fetchAttackerProfile(sourceIp: string) {
  const res = await request(`${API_BASE}/attackers/${encodeURIComponent(sourceIp)}/profile`);
  return res.json();
}

export async function listCopilotConversations(q = '') {
  const res = await request(`${API_BASE}/copilot/conversations${q ? `?q=${encodeURIComponent(q)}` : ''}`);
  return res.json();
}

export async function createCopilotConversation(title = 'New Investigation') {
  const res = await request(`${API_BASE}/copilot/conversations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title }),
  });
  return res.json();
}

export async function getCopilotConversation(convId: string) {
  const res = await request(`${API_BASE}/copilot/conversations/${encodeURIComponent(convId)}`);
  return res.json();
}

export async function renameCopilotConversation(convId: string, title: string) {
  const res = await request(`${API_BASE}/copilot/conversations/${encodeURIComponent(convId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title }),
  });
  return res.json();
}

export async function deleteCopilotConversation(convId: string) {
  const res = await request(`${API_BASE}/copilot/conversations/${encodeURIComponent(convId)}`, {
    method: 'DELETE',
  });
  return res.json();
}

export async function analyzeIncident(targetType: 'session' | 'alert', targetId: string) {
  const res = await request(`${API_BASE}/copilot/analyze-incident`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target_type: targetType, target_id: targetId }),
  });
  return res.json();
}

export async function listReports() {
  const res = await request(`${API_BASE}/reports`);
  return res.json();
}

export interface ReportRequestPayload {
  report_type: string;
  format: string;
  target_id?: string;
  date_from?: string;
  date_to?: string;
  timezone?: string;
  use_ai?: boolean;
  classification_filter?: string;
  severity_filter?: string;
  sensor_filter?: string;
  included_sections?: string[];
}

export interface ReportPreviewPayload {
  report_id: string;
  title: string;
  report_type: string;
  target_id?: string | null;
  date_from?: string | null;
  date_to?: string | null;
  timezone: string;
  generated_at: string;
  environment?: string;
  confidentiality?: string;
  filter_summary?: string;
  included_sections?: string[];
  executive_summary: string;
  metrics: Record<string, number>;
  classification_distribution?: Record<string, number>;
  incident_overview?: Record<string, unknown>;
  activity_timeline?: Array<{
    event_id: number;
    timestamp: string;
    category: string;
    event_type: string;
    session_id: string;
    observed_source: string;
    sensor: string;
  }>;
  activity_timeline_total?: number;
  findings: string[];
  ml_assessment?: {
    label?: string;
    score?: number | null;
    review_required?: boolean;
    limitation?: string;
  } | null;
  mitre_candidates?: Array<{
    technique_id: string;
    technique_name: string;
    tactic: string;
    mapping_status: string;
    evidence_summary?: string;
    observation?: string;
  }>;
  historical_matches?: Array<{
    session_id: string;
    similarity_score: number;
    start_time?: string | null;
    matching_features?: string[];
    differences?: string[];
  }>;
  annotations?: Array<{
    id: number;
    operator_name: string;
    kind: string;
    event_id?: number | null;
    body: string;
    created_at: string;
  }>;
  recommended_actions?: string[];
  ai_assessment?: {
    included: boolean;
    status: string;
    source?: string;
    note?: string;
    summary?: string;
  };
  ai_summary?: string | null;
  evidence_integrity?: {
    export_scope: string;
    generated_at: string;
    session_count: number;
    event_count: number;
    event_id_range: string;
    payload_sha256: string;
    redaction_applied: boolean;
  };
}

export async function previewReport(payload: ReportRequestPayload): Promise<ReportPreviewPayload> {
  const res = await request(`${API_BASE}/reports/preview`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function createReport(payload: ReportRequestPayload) {
  const res = await request(`${API_BASE}/reports`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function deleteReport(reportId: string) {
  const res = await request(`${API_BASE}/reports/${encodeURIComponent(reportId)}`, {
    method: 'DELETE',
  });
  return res.json();
}

export async function downloadReport(reportId: string, format: string) {
  const res = await request(`${API_BASE}/reports/${encodeURIComponent(reportId)}/download`);
  saveDownload(await res.blob(), `${reportId}.${format}`);
}

export async function streamCopilotMessage(
  convId: string,
  question: string,
  context: Record<string, unknown> | undefined,
  onEvent: (event: string, data: Record<string, unknown>) => void,
  signal?: AbortSignal,
) {
  const res = await request(`${API_BASE}/copilot/conversations/${encodeURIComponent(convId)}/messages`, {
    method: 'POST',
    headers: { Accept: 'text/event-stream', 'Content-Type': 'application/json' },
    body: JSON.stringify({ question, context }),
    signal,
  });
  if (!res.body) {
    throw new Error(`Copilot request failed (${res.status})`);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let sawDone = false;
  const processBlock = (part: string) => {
    let evName = 'message';
    let evData = '';
    for (const line of part.split('\n')) {
      if (line.startsWith('event:')) evName = line.slice(6).trim();
      else if (line.startsWith('data:')) evData += line.slice(5).trim();
    }
    if (evData) {
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(evData);
      } catch {
        onEvent('error', { ai_status: 'incomplete', detail: 'Malformed Copilot stream frame.' });
        return;
      }
      if (evName === 'done') sawDone = true;
      onEvent(evName, parsed);
    }
  };
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      buffer += decoder.decode();
      if (buffer.trim()) processBlock(buffer);
      break;
    }
    buffer += decoder.decode(value, { stream: true });
    const parts = buffer.split('\n\n');
    buffer = parts.pop() || '';
    for (const part of parts) {
      processBlock(part);
    }
  }
  if (!sawDone && !signal?.aborted) {
    onEvent('error', { ai_status: 'incomplete', detail: 'Copilot stream closed before completion.' });
  }
}

export async function fetchAdminOperators() {
  const res = await request(`${API_BASE}/admin/operators`);
  return res.json();
}

export async function fetchAdminAuditLogs() {
  const res = await request(`${API_BASE}/admin/audit-logs`);
  return res.json();
}

export async function downloadExport(entity: string, format: 'csv' | 'json' = 'csv') {
  const res = await request(`${API_BASE}/export/${encodeURIComponent(entity)}?format=${format}`);
  saveDownload(await res.blob(), `honeynet_${entity}.${format}`);
  return { truncated: res.headers.get('X-Export-Truncated') === 'true', rowCount: res.headers.get('X-Export-Row-Count') };
}

function saveDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function createAdminOperator(payload: { username: string; password: string; role: 'viewer' | 'analyst' | 'admin' }, proof: string) {
  const res = await request(`${API_BASE}/admin/operators`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Step-Up': proof }, body: JSON.stringify(payload),
  });
  return res.json();
}

export async function fetchAdminStats() {
  return (await request(`${API_BASE}/admin/stats`)).json();
}
export async function adminReauth(password: string, totp_code?: string) {
  return (await request(`${API_BASE}/admin/reauth`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password, totp_code }) })).json();
}
export async function updateAdminOperator(id: number, changes: { role?: 'viewer' | 'analyst' | 'admin'; is_active?: boolean; unlock?: boolean; revoke_sessions?: boolean; temporary_password?: string; reset_totp?: boolean }, proof: string) {
  return (await request(`${API_BASE}/admin/operators/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-Step-Up': proof }, body: JSON.stringify(changes) })).json();
}

export type OperatorIdentity = { username: string; role: string; totp_enabled?: boolean; must_change_password?: boolean; must_enroll_totp?: boolean };
export function accountRestricted(operator: OperatorIdentity) { return !!(operator.must_change_password || operator.must_enroll_totp); }
export async function changePassword(password: string, new_password: string, totp_code?: string) {
  return (await request(`${API_BASE}/auth/password/change`, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password,new_password,totp_code})})).json();
}
export async function beginTotp(password: string): Promise<{secret:string;qr_image:string;expires_in:number}> {
  return (await request(`${API_BASE}/auth/totp/begin`, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password})})).json();
}
export async function confirmTotp(code: string): Promise<{status:string;sign_in_required:boolean;recovery_codes:string[]}> {
  return (await request(`${API_BASE}/auth/totp/confirm`, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})})).json();
}

export async function regenerateRecoveryCodes(password: string, totp_code: string): Promise<{ recovery_codes: string[] }> {
  return (await request(`${API_BASE}/auth/recovery-codes/regenerate`, {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password,totp_code})})).json();
}

export type CaseStatus = 'OPEN' | 'ACKNOWLEDGED' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';
export type CaseSeverity = 'INFO' | 'WARNING' | 'HIGH' | 'CRITICAL';
export interface SocCase {
  id:number; alert_type:string; detector_severity:CaseSeverity; severity:CaseSeverity;
  session_id:string|null; source_ip:string|null; details:string|null; timestamp:string;
  status:CaseStatus; assignee_id:number|null; assignee_name:string|null; version:number;
}
export interface CaseHistory { id:number; actor_name:string; action:string; note:string|null; changes:string; created_at:string }
export interface CaseDetail { case:SocCase; history:CaseHistory[]; next_history_before:number|null }
export interface DetectionPolicy { revision:number; settings:{ login_attempts:number; commands:number; downloads:number; ml_malicious:number; ml_suspicious_min:number } }
export interface PolicyHistory { revision:number; actor_name:string; settings:string; reason:string; created_at:string }
export type CaseMutation = {version:number;action:'status'|'assign'|'note'|'escalate';status?:CaseStatus;assignee_id?:number|null;severity?:CaseSeverity;note?:string};
export async function fetchSocAlerts(query:URLSearchParams):Promise<{items:SocCase[];next_before:number|null}> {
  return (await request(`${API_BASE}/soc/alerts?${query}`)).json();
}
export async function fetchSocCase(id:number,before?:number):Promise<CaseDetail> {
  return (await request(`${API_BASE}/soc/alerts/${id}${before ? '?before='+before : ''}`)).json();
}
export async function fetchSocAssignees():Promise<{id:number;username:string;role:string}[]> {
  return (await request(`${API_BASE}/soc/assignees`)).json();
}
export async function mutateSocCase(id:number, payload:CaseMutation):Promise<CaseDetail> {
  return (await request(`${API_BASE}/soc/alerts/${id}/actions`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})).json();
}
export async function fetchDetectionPolicy():Promise<DetectionPolicy> {
  return (await request(`${API_BASE}/soc/policy`)).json();
}
export async function updateDetectionPolicy(policy:DetectionPolicy,reason:string,proof:string):Promise<DetectionPolicy> {
  return (await request(`${API_BASE}/soc/policy`,{method:'PUT',headers:{'Content-Type':'application/json','X-Step-Up':proof},body:JSON.stringify({...policy,reason})})).json();
}
export async function fetchPolicyHistory(before?:number):Promise<{items:PolicyHistory[];next_before:number|null}> {
  return (await request(`${API_BASE}/soc/policy/history${before?'?before='+before:''}`)).json();
}

export interface IocRecord {
  id: number;
  indicator: string;
  indicator_type: 'ip' | 'domain' | 'hash' | 'url' | 'username';
  severity: CaseSeverity;
  source: string;
  notes: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export async function fetchIocs(params?: { indicator_type?: string; severity?: string; q?: string }): Promise<IocRecord[]> {
  const query = new URLSearchParams();
  if (params?.indicator_type) query.set('indicator_type', params.indicator_type);
  if (params?.severity) query.set('severity', params.severity);
  if (params?.q) query.set('q', params.q);
  const qs = query.toString();
  return (await request(`${API_BASE}/iocs${qs ? '?' + qs : ''}`)).json();
}

export async function createIoc(payload: { indicator: string; indicator_type: IocRecord['indicator_type']; severity: CaseSeverity; source?: string; notes?: string }): Promise<IocRecord> {
  return (await request(`${API_BASE}/iocs`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })).json();
}

export async function updateIoc(id: number, payload: { severity?: CaseSeverity; source?: string; notes?: string }): Promise<IocRecord> {
  return (await request(`${API_BASE}/iocs/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })).json();
}

export async function deleteIoc(id: number): Promise<{ status: string; id: number }> {
  return (await request(`${API_BASE}/iocs/${id}`, { method: 'DELETE' })).json();
}

export type SseStatus = 'connecting' | 'live' | 'fallback';

export function subscribeLiveEvents(opts: {
  onEvent: (ev: Record<string, unknown>) => void;
  onStatus?: (status: SseStatus) => void;
  initialLastId?: number;
}): () => void {
  let closed = false;
  let controller: AbortController | null = null;
  let lastId = opts.initialLastId ?? 0;
  let attempt = 0;

  const connect = async () => {
    while (!closed) {
      const environment = getEnvironment();
      const generation = authGeneration;
      const headers = new Headers({ Accept: 'text/event-stream' });
      if (lastId > 0) headers.set('Last-Event-ID', String(lastId));
      if (environment === 'demo') {
        const token = sessionStorage.getItem('honeynet_demo_token');
        if (token) headers.set('Authorization', `Bearer ${token}`);
      } else if (csrfToken) {
        headers.set('X-CSRF-Token', csrfToken);
      }

      controller = new AbortController();
      opts.onStatus?.(attempt === 0 ? 'connecting' : 'fallback');

      try {
        const res = await fetch(route(`${API_BASE}/events/stream`, environment), {
          headers,
          credentials: environment === 'demo' ? 'omit' : 'same-origin',
          signal: controller.signal,
        });
        if (res.status === 401 && generation === authGeneration) {
          clearAuthState();
          window.dispatchEvent(new Event('honeynet-session-ended'));
          return;
        }
        if (!res.ok || !res.body) throw new Error(`SSE HTTP ${res.status}`);

        attempt = 0;
        opts.onStatus?.('live');
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';

        while (!closed) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const frames = buf.split('\n\n');
          buf = frames.pop() || '';
          for (const frame of frames) {
            if (!frame.trim() || frame.startsWith(':')) continue;
            let evName = 'message';
            let evId = '';
            const dataLines: string[] = [];
            for (const line of frame.split('\n')) {
              if (line.startsWith('event:')) evName = line.slice(6).trim();
              else if (line.startsWith('id:')) evId = line.slice(3).trim();
              else if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
            }
            if (evName === 'session_expired') {
              clearAuthState();
              window.dispatchEvent(new Event('honeynet-session-ended'));
              return;
            }
            if (evName === 'telemetry' && dataLines.length > 0) {
              if (evId && /^\d+$/.test(evId)) lastId = Math.max(lastId, Number(evId));
              try {
                opts.onEvent(JSON.parse(dataLines.join('\n')));
              } catch { /* ignore malformed frame */ }
            }
          }
        }
      } catch {
        if (closed) return;
      }

      if (closed) return;
      attempt += 1;
      opts.onStatus?.('fallback');
      const delay = Math.min(15000, 1000 * Math.pow(2, Math.min(attempt, 4)));
      await new Promise((r) => setTimeout(r, delay));
    }
  };

  void connect();
  return () => {
    closed = true;
    controller?.abort();
  };
}

export async function startLocalReview(session: string, revision: string): Promise<{job: string}> {
  const response = await request(`${API_BASE}/sessions/${encodeURIComponent(session)}/review?revision=${encodeURIComponent(revision)}`,
    { method: 'POST', signal: AbortSignal.timeout(15000) });
  return response.json();
}

export interface LocalReviewResult {
  status: string;
  selected: string[];
  offered?: string[];
  model_ms?: number;
}

export async function readLocalReview(job: string): Promise<LocalReviewResult> {
  const response = await request(`${API_BASE}/local-reviews/${encodeURIComponent(job)}`);
  return response.json();
}

export async function fetchReviewStatus(): Promise<{status: string; model?: string; reason?: string}> {
  const response = await request(`${API_BASE}/local-review-status`, { cache: 'no-store' });
  return response.json();
}
