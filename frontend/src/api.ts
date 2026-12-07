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

export async function fetchTimeline(limit: number = 30) {
  const res = await request(`${API_BASE}/timeline?limit=${limit}`);
  return res.json();
}

export async function fetchEvents(params?: { limit?: number; offset?: number; event_type?: string; source_ip?: string; session_id?: string }) {
  const query = new URLSearchParams();
  if (params?.limit) query.set('limit', String(params.limit));
  if (params?.offset) query.set('offset', String(params.offset));
  if (params?.event_type && params.event_type !== 'ALL') query.set('event_type', params.event_type);
  if (params?.source_ip) query.set('source_ip', params.source_ip);
  if (params?.session_id) query.set('session_id', params.session_id);
  const res = await request(`${API_BASE}/events?${query.toString()}`);
  return res.json();
}

export async function fetchSessions(params?: { limit?: number; offset?: number; predicted_label?: string; status?: string; min_score?: number }) {
  const query = new URLSearchParams();
  if (params?.limit) query.set('limit', String(params.limit));
  if (params?.offset) query.set('offset', String(params.offset));
  if (params?.predicted_label && params.predicted_label !== 'ALL') query.set('predicted_label', params.predicted_label);
  if (params?.status && params.status !== 'ALL') query.set('status', params.status);
  if (params?.min_score && params.min_score > 0) query.set('min_score', String(params.min_score));
  const res = await request(`${API_BASE}/sessions?${query.toString()}`);
  return res.json();
}

export async function fetchSessionDetail(sessionId: string) {
  const res = await request(`${API_BASE}/sessions/${encodeURIComponent(sessionId)}`);
  if (!res.ok) throw new Error('Session not found');
  return res.json();
}

export async function fetchAttackers() {
  const res = await request(`${API_BASE}/attackers`);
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
  const url = URL.createObjectURL(await res.blob());
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `honeynet_${entity}.${format}`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  return { truncated: res.headers.get('X-Export-Truncated') === 'true', rowCount: res.headers.get('X-Export-Row-Count') };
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
