import { useState } from 'react';
import type { FormEvent } from 'react';
import { Eye, EyeOff, ArrowRight, ArrowUpRight, Loader2, ShieldCheck } from 'lucide-react';
import { motion, MotionConfig, useReducedMotion } from 'motion/react';
import './LoginExperience.css';
import { login, setAuthToken } from './api';
import type { OperatorIdentity } from './api';
import { HoneynetLogo, HoneycombCanvas } from './MotionPrimitives';

export type DemoAccount = { label: string; username: string; password: string };
type LoginProps = {
  onSuccess: (operator: OperatorIdentity) => void;
  demoMode: boolean;
  demoAccounts: DemoAccount[];
  sessionMessage?: string;
};

export function DemoBanner() {
  return <div className="demo-mode-banner" role="status">DEMO MODE · Synthetic data only · No operational access</div>;
}

export function LoginView({ onSuccess, demoMode, demoAccounts, sessionMessage }: LoginProps) {
  const reduced = useReducedMotion();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [visible, setVisible] = useState(false);
  const [requiresTotp, setRequiresTotp] = useState(false);
  const [loading, setLoading] = useState(false);
  const [useDemo, setUseDemo] = useState(false);
  const [error, setError] = useState('');
  const clearChallenge = () => { setRequiresTotp(false); setTotpCode(''); setError(''); };
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (loading) return;
    setLoading(true); setError('');
    try {
      const result = await login({ username: username.trim(), password, totp_code: totpCode.trim() || undefined }, useDemo);
      setAuthToken(result.token);
      onSuccess(result.operator);
    } catch (err) {
      const message = err instanceof Error ? err.message : '';
      if (message.includes('TOTP 2FA code required')) { setRequiresTotp(true); setError('Enter your authenticator code.'); }
      else if (message.includes('Too many login attempts')) setError('Too many attempts. Please try again later.');
      else if (message === 'Invalid username or password.') setError('Invalid username, password or authenticator code.');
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
            <div className="login-v2-logo"><HoneynetLogo size={42} animated={!reduced} /><div><strong>HONEYNET</strong><span>Intelligent cybersecurity platform</span></div></div>
            <div className="login-v2-hero"><span>See suspicious activity. Understand the story.</span><p>Explore how decoy systems help detect suspicious activity, analyze behavior and support security investigations.</p></div>
            <div className="login-orbital login-v2-orbit" aria-hidden="true"><svg viewBox="0 0 300 300" fill="none"><circle cx="150" cy="150" r="140" stroke="#00d9ff" opacity=".15" /><circle className="login-ring" cx="150" cy="150" r="125" stroke="#00d9ff" strokeDasharray="24 18 4 14" opacity=".5" /><circle className="login-ring reverse" cx="150" cy="150" r="105" stroke="#00ff9c" strokeDasharray="5 11" opacity=".35" /><path d="M150 66 223 108 223 192 150 234 77 192 77 108Z" stroke="#00d9ff" strokeWidth="1.5" opacity=".6" /></svg></div>
            <small>Honeynet · BLACKGRID</small>
          </div>
        </section>
        <main className="login-v2-main">
          <motion.section className="login-v2-card" aria-label="Sign in" initial={reduced ? false : { opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: reduced ? 0 : .3 }}>
            <h1>Welcome back</h1>
            <p>Sign in to your Honeynet account.</p>
            {sessionMessage && <p role="status">{sessionMessage}</p>}
            {error && <div className="login-v2-error" role="alert">{error}</div>}
            <form onSubmit={submit}>
              <label htmlFor="login-username">Username</label>
              <input id="login-username" autoComplete="username" required maxLength={64} placeholder="Enter your username" value={username} disabled={loading} onChange={e => { setUsername(e.target.value); clearChallenge(); }} />
              <label htmlFor="login-password">Password</label>
              <div className="login-v2-password"><input id="login-password" autoComplete="current-password" type={visible ? 'text' : 'password'} required placeholder="Enter your password" value={password} disabled={loading} onChange={e => { setPassword(e.target.value); clearChallenge(); }} /><button type="button" disabled={loading} aria-label={visible ? 'Hide password' : 'Show password'} aria-pressed={visible} onClick={() => setVisible(!visible)}>{visible ? <EyeOff size={17} /> : <Eye size={17} />}</button></div>
              {requiresTotp && <><label htmlFor="login-totp">Authenticator code</label><input id="login-totp" required autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} value={totpCode} disabled={loading} onChange={e => setTotpCode(e.target.value.replace(/\D/g, ''))} /></>}
              {demoAccounts.length > 0 && <label className="login-demo-choice"><input type="checkbox" checked={useDemo} disabled={loading} onChange={e=>{setUseDemo(e.target.checked);clearChallenge();}} /> Sign in to demo environment</label>}
              <button type="submit" className="login-v2-submit" disabled={loading}>{loading ? <><Loader2 size={16} className="spin" /> Signing in...</> : <>Sign in <ArrowRight size={16} /></>}</button>
            </form>
            {demoAccounts.length > 0 && <section className="login-demo-access" aria-label="Demo access"><div className="login-demo-heading">Demo access <span>Synthetic only · Click to autofill</span></div>
              <table><thead><tr><th>Role</th><th>Username</th><th>Password</th><th><span className="login-sr-only">Autofill</span></th></tr></thead><tbody>
                {demoAccounts.map(account => <tr key={account.username}><td>{account.label}</td><td>{account.username}</td><td>{account.password}</td><td><button type="button" disabled={loading} aria-label={'Fill ' + account.label + ' credentials'} onClick={() => { setUsername(account.username); setPassword(account.password); setUseDemo(true); setVisible(false); clearChallenge(); }}><ArrowUpRight size={14} /></button></td></tr>)}
              </tbody></table>
            </section>}
            <div className="login-v2-footer"><ShieldCheck size={15} /><span>{demoMode ? 'Public demonstration accounts only.' : 'Contact your administrator for access.'}</span></div>
          </motion.section>
        </main>
      </div>
    </div>
  </MotionConfig>;
}

export function StartupScreen() {
  const reduced = useReducedMotion();
  return (
    <div className="blackgrid-bg honeynet-startup">
      <div className="startup-core" aria-hidden="true"><HoneynetLogo size={94} animated={!reduced} /></div>
      <h1>HONEYNET</h1>
      <p>Cyber intelligence system</p>
      <div className="startup-track" aria-hidden="true"><span /></div>
      <p role="status">Checking your sign-in session…</p>
    </div>
  );
}
