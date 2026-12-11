import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Eye, EyeOff, ArrowRight, ArrowUpRight, Loader2, ShieldCheck } from 'lucide-react';
import { motion, MotionConfig, useReducedMotion } from 'motion/react';
import './LoginExperience.css';
import { login, registerViewer } from './api';
import type { OperatorIdentity } from './api';
import { HoneycombCanvas } from './MotionPrimitives';

export type DemoAccount = { label: string; username: string; password: string };
type LoginProps = {
  onSuccess: (operator: OperatorIdentity) => void;
  demoMode: boolean;
  demoAccounts: DemoAccount[];
  sessionMessage?: string;
  registrationEnabled: boolean;
};

export function DemoBanner() {
  return <div className="demo-mode-banner" role="status">DEMO MODE · Synthetic data only · No operational access</div>;
}

function RegistrationForm({ onCancel, onCreated }: { onCancel: () => void; onCreated: (username: string) => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [visible, setVisible] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (loading) return;
    setError('');
    if (password !== confirm) { setError('Passwords do not match.'); return; }
    setLoading(true);
    try {
      const name = username.trim();
      await registerViewer({ username: name, password });
      setPassword(''); setConfirm('');
      onCreated(name);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create your account.');
    } finally { setLoading(false); }
  };
  return <>
    <h1>Create your account</h1>
    <p>Explore Honeynet with a restricted Viewer account.</p>
    <div className="login-register-role"><ShieldCheck size={18} /><div><strong>Viewer access</strong><span>Project overview and aggregate statistics. Analyst and administrator access require approval.</span></div></div>
    {error && <div className="login-v2-error" role="alert">{error}</div>}
    <form onSubmit={submit}>
      <label htmlFor="register-username">Username</label>
      <input id="register-username" autoComplete="username" required minLength={3} maxLength={64} pattern="[A-Za-z0-9][A-Za-z0-9_.\\-]{2,63}" placeholder="Choose a username" value={username} disabled={loading} onChange={e => setUsername(e.target.value)} aria-describedby="register-username-hint" />
      <small id="register-username-hint" className="login-register-hint">3–64 characters; letters, numbers, dots, underscores and hyphens. Start with a letter or number.</small>
      <label htmlFor="register-password">Password</label>
      <div className="login-v2-password"><input id="register-password" autoComplete="new-password" required minLength={12} maxLength={128} type={visible ? 'text' : 'password'} placeholder="At least 12 characters" value={password} disabled={loading} onChange={e => setPassword(e.target.value)} /><button type="button" disabled={loading} aria-label={visible ? 'Hide passwords' : 'Show passwords'} aria-pressed={visible} onClick={() => setVisible(!visible)}>{visible ? <EyeOff size={17} /> : <Eye size={17} />}</button></div>
      <label htmlFor="register-confirm">Confirm password</label>
      <input id="register-confirm" autoComplete="new-password" required minLength={12} maxLength={128} type={visible ? 'text' : 'password'} placeholder="Repeat your password" value={confirm} disabled={loading} onChange={e => setConfirm(e.target.value)} />
      <button type="submit" className="login-v2-submit" disabled={loading}>{loading ? <><Loader2 size={16} className="spin" /> Creating account...</> : <>Create account <ArrowRight size={16} /></>}</button>
    </form>
    <div className="login-register-switch">Already have an account? <button type="button" disabled={loading} onClick={onCancel}>Sign in</button></div>
  </>;
}

export function LoginView({ onSuccess, demoMode, demoAccounts, sessionMessage, registrationEnabled }: LoginProps) {
  const reduced = useReducedMotion();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [visible, setVisible] = useState(false);
  const [requiresTotp, setRequiresTotp] = useState(false);
  const [useRecovery, setUseRecovery] = useState(false);
  const [loading, setLoading] = useState(false);
  const [useDemo, setUseDemo] = useState(false);
  const [registering, setRegistering] = useState(false);
  const [registrationNotice, setRegistrationNotice] = useState('');
  const [error, setError] = useState('');
  const factorInput = useRef<HTMLInputElement>(null);
  useEffect(()=>{if(requiresTotp&&!loading)factorInput.current?.focus();},[requiresTotp,useRecovery,loading]);
  const clearChallenge = () => { setRequiresTotp(false); setUseRecovery(false); setTotpCode(''); setError(''); };
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (loading) return;
    setLoading(true); setError('');
    try {
      const result = await login({ username: username.trim(), password, totp_code: totpCode.trim() || undefined }, useDemo);
      onSuccess(result.operator);
    } catch (err) {
      const message = err instanceof Error ? err.message : '';
      if (message.includes('TOTP 2FA code required')) { setRequiresTotp(true); setError('Enter a fresh authenticator code, or use a saved recovery code.'); }
      else if (message.includes('Too many login attempts')) setError('Too many attempts. Please try again later.');
      else if (message === 'Invalid username or password.' || message === 'Invalid credentials.') setError('Invalid credentials or code. If you just used an authenticator code, wait for a new one.');
      else setError('Unable to sign in. Check your connection and try again.');
    } finally { setLoading(false); }
  };
  return <MotionConfig reducedMotion="user">
    <div className="blackgrid-bg login-experience login-v2">
      {demoMode && <DemoBanner />}
      <div className="login-v2-grid">
        <section className="login-v2-brand">
          <HoneycombCanvas interactive={!reduced} />
          <div className="login-v2-brand-content">
            <div className="login-v2-logo"><img src="/favicon.svg?v=hn3" className="login-brand-mark" alt="" width={46} height={46}/><div><strong>HONEYNET</strong><span>Intelligent cybersecurity platform</span></div></div>
            <div className="login-v2-hero"><span>See suspicious activity. Understand the story.</span><p>Explore how decoy systems help detect suspicious activity, analyze behavior and support security investigations.</p></div>
            <div className="login-orbital login-v2-orbit" aria-hidden="true"><svg viewBox="0 0 300 300" fill="none"><circle cx="150" cy="150" r="140" stroke="#00d9ff" opacity=".15" /><circle className="login-ring" cx="150" cy="150" r="125" stroke="#00d9ff" strokeDasharray="24 18 4 14" opacity=".5" /><circle className="login-ring reverse" cx="150" cy="150" r="105" stroke="#00ff9c" strokeDasharray="5 11" opacity=".35" /><path d="M150 66 223 108 223 192 150 234 77 192 77 108Z" stroke="#00d9ff" strokeWidth="1.5" opacity=".6" /></svg></div>
            <small>Honeynet · BLACKGRID</small>
          </div>
        </section>
        <main className="login-v2-main">
          <motion.section className="login-v2-card" aria-label={registering && registrationEnabled ? "Create account" : "Sign in"} initial={reduced ? false : { opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: reduced ? 0 : .3 }}>
            {registering && registrationEnabled ? <RegistrationForm
              onCancel={() => setRegistering(false)}
              onCreated={name => { setUsername(name); setPassword(''); setUseDemo(false); clearChallenge(); setRegistering(false); setRegistrationNotice('Account created. Sign in with your new username and password.'); }}
            /> : <>
            {!demoMode&&<a href="/" className="login-home-link">← Product website</a>}
            <h1>Welcome back</h1>
            <p>Sign in to your Honeynet account.</p>
            <div className="login-environment" role="status">{useDemo||demoMode?'DEMO · Synthetic environment':'OPERATIONAL · Protected workspace'}</div>
            {sessionMessage && <p role="status">{sessionMessage}</p>}
            {registrationNotice && <div className="login-register-notice" role="status">{registrationNotice}</div>}
            {error && <div className="login-v2-error" role="alert">{error}</div>}
            <form onSubmit={submit}>
              <label htmlFor="login-username">Username</label>
              <input id="login-username" autoComplete="username" required maxLength={64} placeholder="Enter your username" value={username} disabled={loading} onChange={e => { setUsername(e.target.value); clearChallenge(); }} />
              <label htmlFor="login-password">Password</label>
              <div className="login-v2-password"><input id="login-password" autoComplete="current-password" type={visible ? 'text' : 'password'} required placeholder="Enter your password" value={password} disabled={loading} onChange={e => { setPassword(e.target.value); clearChallenge(); }} /><button type="button" disabled={loading} aria-label={visible ? 'Hide password' : 'Show password'} aria-pressed={visible} onClick={() => setVisible(!visible)}>{visible ? <EyeOff size={17} /> : <Eye size={17} />}</button></div>
              {requiresTotp && <>
                <label htmlFor="login-totp">{useRecovery ? 'Recovery code' : 'Authenticator code'}</label>
                <input ref={factorInput} id="login-totp" required autoComplete={useRecovery ? 'off' : 'one-time-code'} inputMode={useRecovery ? 'text' : 'numeric'} pattern={useRecovery ? '[0-9a-fA-F]{32}' : '[0-9]{6}'} maxLength={useRecovery ? 32 : 6} value={totpCode} disabled={loading} onChange={e => setTotpCode(useRecovery ? e.target.value.replace(/[^0-9a-fA-F]/g, '') : e.target.value.replace(/\D/g, ''))} />
                <div className="login-register-switch"><button type="button" disabled={loading} onClick={() => { setUseRecovery(!useRecovery); setTotpCode(''); setError(''); }}>{useRecovery ? 'Use authenticator instead' : 'Use a recovery code'}</button></div>
                {useRecovery && <p>Recovery requires your password, revokes existing sessions and requires a new authenticator. All old recovery codes become invalid.</p>}
              </>}
              {demoAccounts.length > 0 && <label className="login-demo-choice"><input type="checkbox" checked={useDemo} disabled={loading} onChange={e=>{setUseDemo(e.target.checked);clearChallenge();}} /> Sign in to demo environment</label>}
              <button type="submit" className="login-v2-submit" disabled={loading}>{loading ? <><Loader2 size={16} className="spin" /> Signing in...</> : <>Sign in <ArrowRight size={16} /></>}</button>
            </form>
            {registrationEnabled && <div className="login-register-switch">New to Honeynet? <button type="button" disabled={loading} onClick={() => { setPassword(''); setVisible(false); setUseDemo(false); clearChallenge(); setRegistrationNotice(''); setRegistering(true); }}>Create an account</button></div>}
            {demoAccounts.length > 0 && <section className="login-demo-access" aria-label="Demo access"><div className="login-demo-heading">Demo access <span>Synthetic only · Click to autofill</span></div>
              <table><thead><tr><th>Role</th><th>Username</th><th>Password</th><th><span className="login-sr-only">Autofill</span></th></tr></thead><tbody>
                {demoAccounts.map(account => <tr key={account.username}><td>{account.label}</td><td>{account.username}</td><td>{account.password}</td><td><button type="button" disabled={loading} aria-label={'Fill ' + account.label + ' credentials'} onClick={() => { setUsername(account.username); setPassword(account.password); setUseDemo(true); setVisible(false); clearChallenge(); }}><ArrowUpRight size={14} /></button></td></tr>)}
              </tbody></table>
            </section>}
            <div className="login-v2-footer"><ShieldCheck size={15} /><span>{demoMode ? 'Public demonstration accounts only.' : registrationEnabled ? 'Contact your administrator for elevated access.' : 'Contact your administrator for access.'}</span></div>
            </>}
          </motion.section>
        </main>
      </div>
    </div>
  </MotionConfig>;
}

export function StartupScreen({unavailable=false,onRetry}:{unavailable?:boolean;onRetry?:()=>void}={}) {

  return (
    <div className="blackgrid-bg honeynet-startup">
      <div className="startup-core" aria-hidden="true"><img src="/favicon.svg?v=hn3" className="login-brand-mark" alt="" width={94} height={94}/></div>
      <h1>HONEYNET</h1>
      <p>Cyber intelligence system</p>
      {unavailable?<><p role="alert">Unable to reach the workspace. Check that Honeynet is running.</p><button className="viewer-button" type="button" onClick={onRetry}>Retry connection</button><a className="login-home-link" href="/">Product website</a></>:<><div className="startup-track" aria-hidden="true"><span /></div><p role="status">Checking your sign-in session…</p></>}
    </div>
  );
}
