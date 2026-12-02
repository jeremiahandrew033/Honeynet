import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Users, ShieldCheck, RefreshCw } from 'lucide-react';
import { createAdminOperator, fetchAdminOperators, fetchAdminAuditLogs } from './api';
import './RoleExperience.css';

type Role = 'viewer' | 'analyst' | 'admin';
type Account = { id: number; username: string; role: Role; totp_enabled: number; is_active: number };
type Audit = { id: number; event_type: string; username: string | null; timestamp: string; details: string | null };

export function AdminWorkspace() {
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [audit, setAudit] = useState<Audit[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>('viewer');
  const refresh = useCallback(async () => {
    setLoading(true); setError('');
    try {
      const [people, history] = await Promise.all([fetchAdminOperators(), fetchAdminAuditLogs()]);
      if (!Array.isArray(people) || !Array.isArray(history)) throw new Error('Invalid response.');
      setAccounts(people); setAudit(history);
    } catch { setError('Unable to load administration data. Check your connection and permissions.'); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (saving) return;
    if (role === 'admin' && !window.confirm('Create an account with full administrator privileges?')) return;
    setSaving(true); setNotice(''); setError('');
    try {
      await createAdminOperator({ username: username.trim(), password, role });
      setUsername(''); setRole('viewer');
      setNotice('Account created. Share its credentials privately with the authorized user.');
      await refresh();
    } catch { setError('Account creation failed. Check the username, password and administrator permissions.'); }
    finally { setSaving(false); setPassword(''); }
  };
  return <section className="admin-workspace">
    <div className="viewer-section-heading"><div><div className="viewer-eyebrow"><ShieldCheck size={17} /> ADMINISTRATOR ACCESS</div><h1>Manage Honeynet accounts</h1></div><button type="button" className="viewer-button" disabled={loading || saving} onClick={() => void refresh()}><RefreshCw size={16} /> Refresh</button></div>
    <p>Provision accounts with only the access they need and review recorded security audit events.</p>
    {error && <p className="viewer-sync-warning" role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}
    <div className="sample-demo"><h2><Users size={20} /> Create an account</h2>
      <form onSubmit={create} className="admin-create">
        <label>Username<input required minLength={3} maxLength={64} autoComplete="off" value={username} onChange={e => setUsername(e.target.value)} disabled={saving} /></label>
        <label>Password<input type="password" required minLength={12} autoComplete="new-password" value={password} onChange={e => setPassword(e.target.value)} disabled={saving} /></label>
        <label>Account role<select value={role} onChange={e => setRole(e.target.value as Role)} disabled={saving}><option value="viewer">Viewer — demo and aggregate statistics</option><option value="analyst">Analyst — investigations and exports</option><option value="admin">Administrator — account management</option></select></label>
        <button type="submit" className="viewer-button primary" disabled={saving}>{saving ? 'Creating…' : 'Create account'}</button>
      </form><p className="viewer-hint">Use a unique strong password. No default account is created automatically. Password changes and TOTP enrollment are not part of this screen.</p>
    </div>
    <div className="sample-demo"><h2>Registered accounts</h2><div className="soc-table-wrapper"><table className="soc-table"><thead><tr><th>Username</th><th>Role</th><th>Status</th><th>2FA</th></tr></thead><tbody>{accounts.map(a => <tr key={a.id}><td>{a.username}</td><td>{a.role}</td><td>{a.is_active ? 'Active' : 'Disabled'}</td><td>{a.totp_enabled ? 'Enabled' : 'Not enabled'}</td></tr>)}</tbody></table></div>{!accounts.length && <p>{loading ? 'Loading…' : 'No accounts returned.'}</p>}</div>
    <div className="sample-demo"><h2>Recent security audit events</h2><div className="soc-table-wrapper"><table className="soc-table"><thead><tr><th>Time</th><th>Account</th><th>Event</th><th>Details</th></tr></thead><tbody>{audit.map(a => <tr key={a.id}><td>{a.timestamp}</td><td>{a.username || '—'}</td><td>{a.event_type}</td><td>{a.details || '—'}</td></tr>)}</tbody></table></div>{!audit.length && <p>{loading ? 'Loading…' : 'No audit events returned.'}</p>}</div>
  </section>;
}
