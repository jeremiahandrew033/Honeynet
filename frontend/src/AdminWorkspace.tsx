import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Plus, RefreshCw, ShieldCheck, X } from 'lucide-react';
import { motion, useReducedMotion } from 'motion/react';
import { adminReauth, createAdminOperator, fetchAdminOperators, fetchAdminAuditLogs, fetchAdminStats, updateAdminOperator } from './api';
import './RoleExperience.css';

type Role = 'viewer' | 'analyst' | 'admin';
type Account = { id: number; username: string; role: Role; totp_enabled: number; is_active: number; failed_login_attempts: number; locked_until: string | null; created_at: string; must_change_password?: number; must_enroll_totp?: number };
type Audit = { id: number; event_type: string; username: string | null; timestamp: string; details: string | null };
type Stats = { total: number; active: number; disabled: number; locked: number; repeated_failures: number; two_factor: number; failed_logins_24h: number; roles: Record<string, number> };
type Changes = { role?: Role; is_active?: boolean; unlock?: boolean; revoke_sessions?: boolean; temporary_password?: string; reset_totp?: boolean };
const accountStatus = (account: Account) => !account.is_active ? 'Disabled' : 'Active';

export function AdminWorkspace({ username }: { username: string }) {
  const reduced = useReducedMotion();
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [audit, setAudit] = useState<Audit[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [query, setQuery] = useState('');
  const [roleFilter, setRoleFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [sort, setSort] = useState('name');
  const [page, setPage] = useState(0);
  const [dialogMode, setDialogMode] = useState<'create' | 'update' | null>(null);
  const [target, setTarget] = useState<Account | null>(null);
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [role, setRole] = useState<Role>('viewer');
  const [action, setAction] = useState('unlock');
  const [ownPassword, setOwnPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [formError, setFormError] = useState('');
  const dialog = useRef<HTMLDialogElement>(null);
  const refresh = useCallback(async () => {
    setLoading(true); setError('');
    try {
      const [people, history, summary] = await Promise.all([fetchAdminOperators(), fetchAdminAuditLogs(), fetchAdminStats()]);
      setAccounts(people); setAudit(history); setStats(summary);
    } catch { setError('Unable to load administration data. Retry the connection.'); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => {
    const timer = window.setTimeout(() => { void refresh(); }, 0);
    return () => window.clearTimeout(timer);
  }, [refresh]);
  const filtered = useMemo(() => accounts.filter(a => a.username.toLowerCase().includes(query.toLowerCase()) && (roleFilter === 'all' || a.role === roleFilter) && (statusFilter === 'all' || accountStatus(a) === statusFilter)).sort((a,b) => sort === 'name' ? a.username.localeCompare(b.username) : b.created_at.localeCompare(a.created_at)), [accounts, query, roleFilter, statusFilter, sort]);
  const pageCount = Math.max(1, Math.ceil(filtered.length / 10));
  const currentPage = Math.min(page, pageCount - 1);
  const open = (mode: 'create' | 'update', account: Account | null = null) => {
    setTarget(account); setDialogMode(mode); setName(''); setPassword(''); setConfirm(''); setRole(account?.role ?? 'viewer'); setAction('unlock'); setOwnPassword(''); setTotp(''); setFormError('');
    dialog.current?.showModal();
  };
  const close = () => { dialog.current?.close(); setDialogMode(null); setPassword(''); setConfirm(''); setOwnPassword(''); setTotp(''); setFormError(''); };
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (saving) return;
    if ((dialogMode === 'create' || action === 'reset-password') && password !== confirm) { setFormError('Passwords do not match.'); return; }
    if (dialogMode === 'create' && role === 'admin' && !window.confirm('Create an administrator with full account management access?')) return;
    if (dialogMode === 'update' && action === 'reset-totp' && !window.confirm('Invalidate this authenticator and require verified re-enrollment?')) return;
    setSaving(true); setFormError(''); setNotice('');
    try {
      const { proof } = await adminReauth(ownPassword, totp || undefined);
      if (dialogMode === 'create') await createAdminOperator({ username: name.trim(), password, role }, proof);
      else if (target) {
        const changes: Changes = action === 'role' ? { role } : action === 'toggle' ? { is_active: !target.is_active } : action === 'revoke' ? { revoke_sessions: true } : action === 'reset-password' ? { temporary_password: password } : action === 'reset-totp' ? { reset_totp: true } : { unlock: true };
        await updateAdminOperator(target.id, changes, proof);
      }
      close(); setNotice('Account operation completed.'); await refresh();
    } catch { setFormError('Operation rejected. Check administrator password, authenticator code, permissions and account restrictions.'); }
    finally { setSaving(false); setOwnPassword(''); setTotp(''); }
  };
  const cards = stats ? [['Total accounts',stats.total],['Enabled accounts',stats.active],['Disabled',stats.disabled],['Locked accounts',stats.locked],['Repeated failures',stats.repeated_failures],['2FA enabled',stats.two_factor],['Failed logins · 24h',stats.failed_logins_24h]] : [['Total accounts','—'],['Enabled accounts','—'],['Disabled','—'],['Locked accounts','—'],['Repeated failures','—'],['2FA enabled','—'],['Failed logins · 24h','—']];
  return <section className="admin-workspace iam-workspace">
    <header className="iam-heading"><div><div className="viewer-eyebrow"><ShieldCheck size={17} /> ADMINISTRATION</div><h1>Identity &amp; Access Management</h1><p>Manage account access, review authentication activity and maintain least privilege. Signed in as {username}.</p></div><div className="iam-actions"><button type="button" className="viewer-button" disabled={loading} onClick={() => void refresh()}><RefreshCw size={16} /> Refresh</button><button type="button" className="viewer-button primary" onClick={() => open('create')}><Plus size={16} /> Create account</button></div></header>
    {error && <p className="viewer-sync-warning" role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}
    <div className="iam-stats" aria-busy={loading}>{cards.map(([label,value],i) => <motion.article key={label} className="iam-panel iam-stat" initial={reduced ? false : {opacity:0,y:8}} animate={{opacity:1,y:0}} transition={{duration:reduced ? 0 : .2,delay:reduced ? 0 : i*.035}}><span>{label}</span><strong>{value}</strong></motion.article>)}</div>
    <section className="iam-panel"><div className="iam-heading"><h2>Operator management</h2><span>{filtered.length} accounts</span></div><div className="iam-filters"><label>Search<input placeholder="Search username" value={query} onChange={e=>{setQuery(e.target.value);setPage(0);}} /></label><label>Role<select value={roleFilter} onChange={e=>{setRoleFilter(e.target.value);setPage(0);}}><option value="all">All roles</option>{['viewer','analyst','admin'].map(r=><option key={r}>{r}</option>)}</select></label><label>Status<select value={statusFilter} onChange={e=>{setStatusFilter(e.target.value);setPage(0);}}><option value="all">All statuses</option>{['Active','Disabled'].map(s=><option key={s}>{s}</option>)}</select></label><label>Sort<select value={sort} onChange={e=>{setSort(e.target.value);setPage(0);}}><option value="name">Username</option><option value="newest">Newest first</option></select></label></div>
    <div className="iam-table-wrap"><table className="soc-table"><thead><tr><th>Username</th><th>Role</th><th>Status</th><th>2FA</th><th>Failed attempts</th><th>Created (UTC)</th><th>Action</th></tr></thead><tbody>{filtered.slice(currentPage*10,currentPage*10+10).map(a=><tr key={a.id}><td>{a.username}{a.username===username?' (you)':''}</td><td><span className={'iam-role '+a.role}>{a.role}</span></td><td>{accountStatus(a)}</td><td>{a.must_enroll_totp?'Enrollment required':a.totp_enabled?'Enabled':'Not enrolled'}{a.must_change_password?' · Password change required':''}</td><td>{a.failed_login_attempts}</td><td>{a.created_at}</td><td><button type="button" className="viewer-button" onClick={()=>open('update',a)}>Manage</button></td></tr>)}</tbody></table></div>{!filtered.length&&<p>{loading?'Loading accounts…':'No matching accounts.'}</p>}<div className="iam-actions"><button type="button" className="viewer-button" disabled={currentPage===0} onClick={()=>setPage(currentPage-1)}>Previous</button><span>Page {currentPage+1} / {pageCount}</span><button type="button" className="viewer-button" disabled={currentPage+1>=pageCount} onClick={()=>setPage(currentPage+1)}>Next</button></div></section>
    <div className="iam-bottom"><section className="iam-panel"><h2>Role distribution</h2>{['admin','analyst','viewer'].map(r=><div className="iam-bar-row" key={r}><div><span>{r}</span><strong>{stats?.roles[r]??(stats?0:'—')}</strong></div><div className="iam-bar-track"><motion.div initial={false} animate={{width:(stats?.total?100*(stats.roles[r]??0)/stats.total:0)+'%'}} transition={{duration:reduced?0:.35}} /></div></div>)}</section><section className="iam-panel"><h2>Recent security activity</h2>{audit.slice(0,5).map(a=><div className="iam-audit-item" key={a.id}><strong>{a.event_type.replaceAll('_',' ')}</strong><span>{a.username??'Unknown'} · {a.timestamp} UTC</span></div>)}{!audit.length&&<p>{loading?'Loading…':'No audit events returned.'}</p>}</section></div>
    <section className="iam-panel"><h2>Authentication audit</h2><p>Recent records returned by the server. This table is not a complete audit archive.</p><div className="iam-table-wrap"><table className="soc-table"><thead><tr><th>Time (UTC)</th><th>Account</th><th>Event</th><th>Details</th></tr></thead><tbody>{audit.map(a=><tr key={a.id}><td>{a.timestamp}</td><td>{a.username||'—'}</td><td>{a.event_type}</td><td>{a.details||'—'}</td></tr>)}</tbody></table></div></section>
    <dialog ref={dialog} className="iam-dialog" onCancel={e=>{e.preventDefault();if(!saving)close();}}><div className="iam-heading"><h2>{dialogMode==='create'?'Create account':'Manage '+(target?.username??'account')}</h2><button type="button" className="viewer-button" aria-label="Close dialog" disabled={saving} onClick={close}><X size={17}/></button></div><form className="admin-create" onSubmit={submit}>
    {dialogMode==='create'?<><label>Username<input required minLength={3} maxLength={64} value={name} onChange={e=>setName(e.target.value)}/></label><label>Password<input required type="password" minLength={12} autoComplete="new-password" value={password} onChange={e=>setPassword(e.target.value)}/></label><small>Use a unique password of at least 12 characters.</small><label>Confirm password<input required type="password" autoComplete="new-password" value={confirm} onChange={e=>setConfirm(e.target.value)}/></label></>:<label>Action<select value={action} onChange={e=>setAction(e.target.value)}><option value="unlock">Clear failure counter</option><option value="revoke">Revoke all sessions</option>{target?.username!==username&&<><option value="toggle">{target?.is_active?'Disable':'Enable'} account</option><option value="role">Change role</option><option value="reset-password">Reset password</option><option value="reset-totp">Reset 2FA (force enrollment)</option></>}</select></label>}
    {dialogMode==='update'&&action==='reset-password'&&<><p>Provide a temporary password privately. The account must replace it at next sign-in; all sessions will be revoked.</p><label>Temporary password<input required type="password" minLength={12} maxLength={1024} autoComplete="new-password" value={password} onChange={e=>setPassword(e.target.value)}/></label><label>Confirm temporary password<input required type="password" autoComplete="new-password" value={confirm} onChange={e=>setConfirm(e.target.value)}/></label></>}
    {dialogMode==='update'&&action==='reset-totp'&&<p>Only perform verified account recovery. The old factor will be invalidated, sessions revoked, and the owner must enroll a new factor.</p>}
    {(dialogMode==='create'||action==='role')&&<label>Role<select value={role} onChange={e=>setRole(e.target.value as Role)}><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option></select></label>}
    <p>Confirm this operation with your own administrator credentials. Role or status changes revoke the target's sessions.</p><label>Your password<input required type="password" autoComplete="current-password" value={ownPassword} onChange={e=>setOwnPassword(e.target.value)}/></label><label>Your authenticator code (if enabled)<input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={totp} onChange={e=>setTotp(e.target.value)}/></label>{formError&&<p role="alert">{formError}</p>}<button className="viewer-button primary" type="submit" disabled={saving}>{saving?'Confirming…':'Confirm '+(dialogMode==='create'?'creation':'operation')}</button></form></dialog>
  </section>;
}
