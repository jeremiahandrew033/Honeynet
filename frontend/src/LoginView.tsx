import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { AnimatePresence, motion, MotionConfig, useReducedMotion } from 'motion/react';
import { ArrowLeft, ArrowRight, ArrowUpRight, Eye, EyeOff, KeyRound, Loader2, ShieldCheck } from 'lucide-react';
import './LoginExperience.css';
import { login, registerViewer } from './api';
import type { OperatorIdentity } from './api';

export type DemoAccount = { label: string; username: string; password: string };
type LoginProps = {
  onSuccess: (operator: OperatorIdentity) => void;
  demoMode: boolean;
  demoAccounts: DemoAccount[];
  sessionMessage?: string;
  registrationEnabled: boolean;
};

const HEX_CELLS: Array<{ cx: number; cy: number; ring: number; active?: number }> = (() => {
  const cells: Array<{ cx: number; cy: number; ring: number; active?: number }> = [];
  const r = 27;
  const activeSet = new Map<string, number>([
    ['0,0', 1],
    ['1,-1', 2],
    ['-1,1', 3],
    ['2,-1', 4],
    ['-2,1', 5],
    ['0,2', 6],
  ]);
  for (let q = -3; q <= 3; q++) {
    for (let s = -2; s <= 2; s++) {
      const dist = Math.max(Math.abs(q), Math.abs(s), Math.abs(q + s));
      if (dist <= 3) {
        const x = 210 + r * Math.sqrt(3) * (q + s / 2);
        const y = 148 + r * 1.5 * s;
        cells.push({ cx: x, cy: y, ring: dist, active: activeSet.get(`${q},${s}`) });
      }
    }
  }
  return cells;
})();

const HONEYCOMB_PATHS = [
  'M 210 148 L 233.4 107.5 L 280.2 107.5',
  'M 210 148 L 186.6 188.5 L 139.8 188.5',
  'M 210 148 L 210 229',
];

function hexPoints(cx: number, cy: number, r: number): string {
  const pts: string[] = [];
  for (let i = 0; i < 6; i++) {
    const a = (Math.PI / 3) * i - Math.PI / 6;
    pts.push(`${(cx + Math.cos(a) * r).toFixed(1)},${(cy + Math.sin(a) * r).toFixed(1)}`);
  }
  return pts.join(' ');
}

function HoneynetHexMark({ size = 34 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true" className="login-brand-mark">
      <polygon points="16,2 28,9 28,23 16,30 4,23 4,9" stroke="#F5F5F5" strokeWidth="1.6" fill="#121418" />
      <polygon points="16,8 23,12 23,20 16,24 9,20 9,12" stroke="#FFA000" strokeWidth="1.6" fill="rgba(255, 160, 0, 0.14)" />
      <circle cx="16" cy="16" r="2.3" fill="#FFA000" />
    </svg>
  );
}

function HoneycombArchitecturalArt({ paused }: { paused: boolean }) {
  return (
    <div className={`login-honeycomb-art ${paused ? 'is-paused' : ''}`} aria-hidden="true">
      <svg viewBox="0 0 420 296" fill="none" className="login-honeycomb-svg">
        <defs>
          <radialGradient id="hn-hc-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#FFA000" stopOpacity="0.16" />
            <stop offset="55%" stopColor="#FFA000" stopOpacity="0.04" />
            <stop offset="100%" stopColor="#090A0C" stopOpacity="0" />
          </radialGradient>
          <radialGradient id="hn-hc-mask-grad" cx="50%" cy="50%" r="52%">
            <stop offset="0%" stopColor="white" stopOpacity="1" />
            <stop offset="68%" stopColor="white" stopOpacity="0.82" />
            <stop offset="100%" stopColor="white" stopOpacity="0" />
          </radialGradient>
          <mask id="hn-hc-fade">
            <rect width="420" height="296" fill="url(#hn-hc-mask-grad)" />
          </mask>
        </defs>
        <ellipse cx="210" cy="148" rx="185" ry="126" fill="url(#hn-hc-glow)" />
        <g mask="url(#hn-hc-fade)">
          {HEX_CELLS.map((cell, idx) => {
            const isCore = cell.ring === 0;
            const ringOpacity = cell.ring === 0 ? 1 : cell.ring === 1 ? 0.92 : cell.ring === 2 ? 0.72 : 0.42;
            return (
              <g key={idx} style={{ opacity: ringOpacity }}>
                <polygon
                  points={hexPoints(cell.cx, cell.cy, isCore ? 24.5 : 24)}
                  className={
                    isCore
                      ? 'login-hex-cell is-core'
                      : cell.active
                        ? `login-hex-cell is-active delay-${cell.active}`
                        : 'login-hex-cell'
                  }
                />
                {isCore && (
                  <polygon
                    points={hexPoints(cell.cx, cell.cy, 15.5)}
                    className="login-hex-core-inner"
                  />
                )}
                {cell.active && !isCore && (
                  <circle cx={cell.cx} cy={cell.cy} r="2" className={`login-hex-dot delay-${cell.active}`} />
                )}
              </g>
            );
          })}
          {HONEYCOMB_PATHS.map((d, idx) => (
            <g key={`p-${idx}`}>
              <path d={d} className="login-hc-trace" />
              <path d={d} className={`login-hc-pulse delay-${idx + 1}`} />
            </g>
          ))}
        </g>
      </svg>
    </div>
  );
}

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
    if (password !== confirm) {
      setError('Passwords do not match.');
      return;
    }
    setLoading(true);
    try {
      const name = username.trim();
      await registerViewer({ username: name, password });
      setPassword('');
      setConfirm('');
      onCreated(name);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create your account.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <h1>Create your account</h1>
      <p>Explore Honeynet with a restricted Viewer account.</p>
      <div className="login-register-role">
        <ShieldCheck size={18} aria-hidden="true" />
        <div>
          <strong>Viewer access</strong>
          <span>Project overview and aggregate statistics. Analyst and administrator access require approval.</span>
        </div>
      </div>
      {error && <div className="login-v2-error" role="alert">{error}</div>}
      <form onSubmit={submit}>
        <label htmlFor="register-username">Username</label>
        <input
          id="register-username"
          autoComplete="username"
          required
          minLength={3}
          maxLength={64}
          pattern="[A-Za-z0-9][A-Za-z0-9_.\\-]{2,63}"
          placeholder="Choose a username"
          value={username}
          disabled={loading}
          onChange={(e) => setUsername(e.target.value)}
          aria-describedby="register-username-hint"
        />
        <small id="register-username-hint" className="login-register-hint">
          3–64 characters; letters, numbers, dots, underscores and hyphens. Start with a letter or number.
        </small>
        <label htmlFor="register-password">Password</label>
        <div className="login-v2-password">
          <input
            id="register-password"
            autoComplete="new-password"
            required
            minLength={12}
            maxLength={128}
            type={visible ? 'text' : 'password'}
            placeholder="At least 12 characters"
            value={password}
            disabled={loading}
            onChange={(e) => setPassword(e.target.value)}
          />
          <button
            type="button"
            disabled={loading}
            aria-label={visible ? 'Hide passwords' : 'Show passwords'}
            aria-pressed={visible}
            onClick={() => setVisible(!visible)}
          >
            {visible ? <EyeOff size={17} /> : <Eye size={17} />}
          </button>
        </div>
        <label htmlFor="register-confirm">Confirm password</label>
        <input
          id="register-confirm"
          autoComplete="new-password"
          required
          minLength={12}
          maxLength={128}
          type={visible ? 'text' : 'password'}
          placeholder="Repeat your password"
          value={confirm}
          disabled={loading}
          onChange={(e) => setConfirm(e.target.value)}
        />
        <button type="submit" className="login-v2-submit" disabled={loading}>
          {loading ? <><Loader2 size={16} className="spin" /> Creating account...</> : <>Create account <ArrowRight size={16} /></>}
        </button>
      </form>
      <div className="login-register-switch">
        Already have an account? <button type="button" disabled={loading} onClick={onCancel}>Sign in</button>
      </div>
    </>
  );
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
  const [tabHidden, setTabHidden] = useState(() => (typeof document !== 'undefined' ? document.hidden : false));
  const factorInput = useRef<HTMLInputElement>(null);
  const brandRef = useRef<HTMLElement>(null);
  const rafRef = useRef<number>(0);

  useEffect(() => {
    const onVis = () => setTabHidden(document.hidden);
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  const handleBrandPointerMove = (e: React.PointerEvent<HTMLElement>) => {
    if (reduced || tabHidden || e.pointerType === 'touch') return;
    const el = brandRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const nx = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
    const ny = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
    cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(() => {
      el.style.setProperty('--hc-px', `${(nx * 8).toFixed(2)}px`);
      el.style.setProperty('--hc-py', `${(ny * 6).toFixed(2)}px`);
    });
  };

  const handleBrandPointerLeave = () => {
    const el = brandRef.current;
    if (!el) return;
    cancelAnimationFrame(rafRef.current);
    el.style.setProperty('--hc-px', '0px');
    el.style.setProperty('--hc-py', '0px');
  };

  useEffect(() => {
    if (!requiresTotp || loading) return;
    factorInput.current?.focus();
    const id = window.setTimeout(() => factorInput.current?.focus(), 260);
    return () => window.clearTimeout(id);
  }, [requiresTotp, useRecovery, loading]);

  const clearChallenge = () => {
    setRequiresTotp(false);
    setUseRecovery(false);
    setTotpCode('');
    setError('');
  };

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (loading) return;
    setLoading(true);
    setError('');
    try {
      const result = await login({ username: username.trim(), password, totp_code: totpCode.trim() || undefined }, useDemo);
      onSuccess(result.operator);
    } catch (err) {
      const message = err instanceof Error ? err.message : '';
      if (message.includes('TOTP 2FA code required')) {
        setRequiresTotp(true);
        setError('Enter a fresh authenticator code, or use a saved recovery code.');
      } else if (message.includes('Too many login attempts')) {
        setError('Too many attempts. Please try again later.');
      } else if (message === 'Invalid username or password.' || message === 'Invalid credentials.') {
        setError('Invalid credentials or code. If you just used an authenticator code, wait for a new one.');
      } else {
        setError('Unable to sign in. Check your connection and try again.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className="login-experience login-v2">
        {demoMode && <DemoBanner />}
        <div className="login-v2-shell">
          <div className="login-v2-grid">
            <section
              ref={brandRef}
              className="login-v2-brand"
              aria-label="Honeynet workspace overview"
              onPointerMove={handleBrandPointerMove}
              onPointerLeave={handleBrandPointerLeave}
            >
              <div className="login-v2-brand-content">
                <motion.div
                  className="login-v2-logo"
                  initial={reduced ? false : { opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: reduced ? 0 : 0.3, ease: [0.16, 1, 0.3, 1] }}
                >
                  <HoneynetHexMark size={36} />
                  <div>
                    <strong>HONEYNET</strong>
                    <span>SECURITY RESEARCH PLATFORM</span>
                  </div>
                </motion.div>

                <motion.div
                  className="login-v2-hero"
                  initial={reduced ? false : { opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: reduced ? 0 : 0.35, delay: reduced ? 0 : 0.05, ease: [0.16, 1, 0.3, 1] }}
                >
                  <h1>
                    Observe.
                    <br />
                    Investigate.
                    <br />
                    <span className="login-hero-accent">Understand.</span>
                  </h1>
                  <p>
                    Monitor suspicious activity, investigate captured sessions and understand threats with evidence-based intelligence.
                  </p>
                  <HoneycombArchitecturalArt paused={Boolean(reduced) || tabHidden} />
                </motion.div>
              </div>
            </section>

            <main className="login-v2-main">
              <motion.section
                className="login-v2-card"
                aria-label={registering && registrationEnabled ? 'Create account' : 'Sign in'}
                initial={reduced ? false : { opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: reduced ? 0 : 0.36, ease: [0.16, 1, 0.3, 1] }}
              >
              {registering && registrationEnabled ? (
                <RegistrationForm
                  onCancel={() => setRegistering(false)}
                  onCreated={(name) => {
                    setUsername(name);
                    setPassword('');
                    setUseDemo(false);
                    clearChallenge();
                    setRegistering(false);
                    setRegistrationNotice('Account created. Sign in with your new username and password.');
                  }}
                />
              ) : (
                <>
                  {!demoMode && (
                    <a href="/" className="login-home-link">
                      <ArrowLeft size={14} aria-hidden="true" />
                      <span>Return to homepage</span>
                    </a>
                  )}

                  <h1>{requiresTotp ? 'Two-factor verification' : 'Welcome back'}</h1>
                  <p>
                    {requiresTotp
                      ? 'Confirm your identity to unlock your workspace.'
                      : 'Sign in to your Honeynet workspace.'}
                  </p>

                  <div className="login-environment" role="status">
                    <span className={`login-env-dot ${useDemo || demoMode ? 'is-demo' : ''}`} aria-hidden="true" />
                    <span>{useDemo || demoMode ? 'DEMO · Synthetic environment' : 'OPERATIONAL'}</span>
                  </div>

                  {sessionMessage && <div className="login-register-notice" role="status">{sessionMessage}</div>}
                  {registrationNotice && <div className="login-register-notice" role="status">{registrationNotice}</div>}

                  <AnimatePresence mode="wait">
                    {error && (
                      <motion.div
                        key={error}
                        className="login-v2-error"
                        role="alert"
                        initial={reduced ? false : { opacity: 0, x: -4 }}
                        animate={{ opacity: 1, x: 0 }}
                        exit={reduced ? undefined : { opacity: 0 }}
                        transition={{ duration: reduced ? 0 : 0.18 }}
                      >
                        {error}
                      </motion.div>
                    )}
                  </AnimatePresence>

                  <form onSubmit={submit}>
                    <AnimatePresence mode="wait" initial={false}>
                      {!requiresTotp ? (
                        <motion.div
                          key="credentials-step"
                          className="login-step-group"
                          initial={reduced ? false : { opacity: 0, y: 6 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={reduced ? undefined : { opacity: 0, y: -6 }}
                          transition={{ duration: reduced ? 0 : 0.24, ease: [0.16, 1, 0.3, 1] }}
                        >
                          <label htmlFor="login-username">Username</label>
                          <input
                            id="login-username"
                            autoComplete="username"
                            required
                            maxLength={64}
                            placeholder="Enter your username"
                            value={username}
                            disabled={loading}
                            onChange={(e) => {
                              setUsername(e.target.value);
                              clearChallenge();
                            }}
                          />
                          <label htmlFor="login-password">Password</label>
                          <div className="login-v2-password">
                            <input
                              id="login-password"
                              autoComplete="current-password"
                              type={visible ? 'text' : 'password'}
                              required
                              placeholder="Enter your password"
                              value={password}
                              disabled={loading}
                              onChange={(e) => {
                                setPassword(e.target.value);
                                clearChallenge();
                              }}
                            />
                            <button
                              type="button"
                              disabled={loading}
                              aria-label={visible ? 'Hide password' : 'Show password'}
                              aria-pressed={visible}
                              onClick={() => setVisible(!visible)}
                            >
                              {visible ? <EyeOff size={17} /> : <Eye size={17} />}
                            </button>
                          </div>
                        </motion.div>
                      ) : (
                        <motion.div
                          key="mfa-step"
                          className="login-step-group"
                          initial={reduced ? false : { opacity: 0, y: 8 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={reduced ? undefined : { opacity: 0, y: -8 }}
                          transition={{ duration: reduced ? 0 : 0.25, ease: [0.16, 1, 0.3, 1] }}
                        >
                          <div className="login-mfa-context">
                            <KeyRound size={15} aria-hidden="true" />
                            <span>Signing in as <strong>{username.trim()}</strong></span>
                          </div>
                          <label htmlFor="login-totp">{useRecovery ? 'Recovery code' : 'Authenticator code'}</label>
                          <input
                            ref={factorInput}
                            id="login-totp"
                            autoFocus
                            required
                            className="login-totp-input"
                            autoComplete={useRecovery ? 'off' : 'one-time-code'}
                            inputMode={useRecovery ? 'text' : 'numeric'}
                            placeholder={useRecovery ? '32-character recovery code' : '6-digit code'}
                            pattern={useRecovery ? '[0-9a-fA-F]{32}' : '[0-9]{6}'}
                            maxLength={useRecovery ? 32 : 6}
                            value={totpCode}
                            disabled={loading}
                            onChange={(e) =>
                              setTotpCode(
                                useRecovery
                                  ? e.target.value.replace(/[^0-9a-fA-F]/g, '')
                                  : e.target.value.replace(/\D/g, ''),
                              )
                            }
                          />
                          <div className="login-mfa-actions">
                            <button
                              type="button"
                              className="login-text-btn"
                              disabled={loading}
                              onClick={() => {
                                setUseRecovery(!useRecovery);
                                setTotpCode('');
                                setError('');
                              }}
                            >
                              {useRecovery ? 'Use authenticator instead' : 'Use a recovery code'}
                            </button>
                            <button
                              type="button"
                              className="login-text-btn"
                              disabled={loading}
                              onClick={clearChallenge}
                            >
                              Back to sign-in
                            </button>
                          </div>
                          {useRecovery && (
                            <p className="login-recovery-note">
                              Recovery requires your password, revokes existing sessions and requires a new authenticator. All old recovery codes become invalid.
                            </p>
                          )}
                        </motion.div>
                      )}
                    </AnimatePresence>

                    {demoAccounts.length > 0 && !requiresTotp && (
                      <label className="login-demo-choice">
                        <input
                          type="checkbox"
                          checked={useDemo}
                          disabled={loading}
                          onChange={(e) => {
                            setUseDemo(e.target.checked);
                            clearChallenge();
                          }}
                        />
                        <span>Sign in to demo environment</span>
                      </label>
                    )}

                    <button type="submit" className="login-v2-submit" disabled={loading}>
                      {loading ? (
                        <><Loader2 size={16} className="spin" /> {requiresTotp ? 'Verifying...' : 'Signing in...'}</>
                      ) : (
                        <>{requiresTotp ? 'Verify and sign in' : 'Sign In'} <ArrowRight size={16} /></>
                      )}
                    </button>
                  </form>

                  {registrationEnabled && !requiresTotp && (
                    <div className="login-register-switch">
                      New to Honeynet?{' '}
                      <button
                        type="button"
                        disabled={loading}
                        onClick={() => {
                          setPassword('');
                          setVisible(false);
                          setUseDemo(false);
                          clearChallenge();
                          setRegistrationNotice('');
                          setRegistering(true);
                        }}
                      >
                        Create an account
                      </button>
                    </div>
                  )}

                  {demoAccounts.length > 0 && !requiresTotp && (
                    <section className="login-demo-access" aria-label="Demo access">
                      <div className="login-demo-heading">
                        Demo access <span>Synthetic only · Click to autofill</span>
                      </div>
                      <table>
                        <thead>
                          <tr>
                            <th>Role</th>
                            <th>Username</th>
                            <th>Password</th>
                            <th><span className="login-sr-only">Autofill</span></th>
                          </tr>
                        </thead>
                        <tbody>
                          {demoAccounts.map((account) => (
                            <tr key={account.username}>
                              <td>{account.label}</td>
                              <td>{account.username}</td>
                              <td>{account.password}</td>
                              <td>
                                <button
                                  type="button"
                                  disabled={loading}
                                  aria-label={`Fill ${account.label} credentials`}
                                  onClick={() => {
                                    setUsername(account.username);
                                    setPassword(account.password);
                                    setUseDemo(true);
                                    setVisible(false);
                                    clearChallenge();
                                  }}
                                >
                                  <ArrowUpRight size={14} />
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </section>
                  )}

                  <div className="login-v2-footer">
                    <ShieldCheck size={15} aria-hidden="true" />
                    <span>
                      {demoMode
                        ? 'Public demonstration accounts only.'
                        : registrationEnabled
                          ? 'Contact your administrator for elevated access.'
                          : 'Contact your administrator for access.'}
                    </span>
                  </div>
                </>
              )}
            </motion.section>
          </main>
          </div>
        </div>
      </div>
    </MotionConfig>
  );
}

export function StartupScreen({ unavailable = false, onRetry }: { unavailable?: boolean; onRetry?: () => void } = {}) {
  return (
    <div className="honeynet-startup">
      <div className="startup-core" aria-hidden="true">
        <HoneynetHexMark size={64} />
      </div>
      <h1>HONEYNET</h1>
      <p>Security Research Platform</p>
      {unavailable ? (
        <>
          <p role="alert" className="startup-alert">Unable to reach the workspace. Check that Honeynet is running.</p>
          <button className="login-v2-submit startup-retry" type="button" onClick={onRetry}>
            Retry connection
          </button>
          <a className="login-home-link" href="/">Return to homepage</a>
        </>
      ) : (
        <>
          <div className="startup-track" aria-hidden="true"><span /></div>
          <p role="status">Checking your sign-in session…</p>
        </>
      )}
    </div>
  );
}
