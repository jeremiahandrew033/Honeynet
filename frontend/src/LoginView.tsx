import React, { useState } from 'react';
import {
  ShieldAlert,
  Lock,
  User,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  ShieldCheck,
  Activity,
  Terminal,
  ArrowRight,
} from 'lucide-react';
import { motion, AnimatePresence, MotionConfig, useReducedMotion } from 'motion/react';
import './LoginExperience.css';
import { login, setAuthToken } from './api';
import { motionTokens } from './motion';
import { HoneycombCanvas, HoneynetLogo } from './MotionPrimitives';

interface LoginProps {
  onSuccess: (operator: { username: string; role: string }) => void;
}

export const LoginView: React.FC<LoginProps> = ({ onSuccess }) => {
  const reduced = useReducedMotion();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [requiresTotp, setRequiresTotp] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      const data = await login({
        username: username.trim(),
        password,
        totp_code: totpCode.trim() || undefined,
      });

      setAuthToken(data.token);
      onSuccess(data.operator);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Authentication failed.';
      if (msg.includes('TOTP 2FA code required')) {
        setRequiresTotp(true);
        setError('Please enter your 6-digit TOTP code.');
      } else {
        setError(msg);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <MotionConfig reducedMotion="user" transition={reduced ? { duration: 0 } : undefined}>
    <div
      className="blackgrid-bg login-experience"
      style={{
        display: 'flex',
        minHeight: '100vh',
        width: '100vw',
        color: '#E6F4FA',
        fontFamily: 'var(--font-sans)',
        overflow: 'hidden',
        position: 'relative',
      }}
    >
      {/* LEFT PANEL: Blackgrid Deception Topology & Military FUI */}
      <div
        style={{
          flex: '1 1 56%',
          position: 'relative',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          padding: '48px 56px',
          backgroundColor: 'rgba(3, 7, 11, 0.85)',
          borderRight: '1px solid rgba(0, 217, 255, 0.18)',
          overflow: 'hidden',
        }}
        className="login-left-panel"
      >
        <HoneycombCanvas interactive={!reduced} />
        <div className="login-orbital" aria-hidden="true"><svg viewBox="0 0 300 300" fill="none"><circle cx="150" cy="150" r="140" stroke="#00d9ff" opacity=".15" /><circle className="login-ring" cx="150" cy="150" r="125" stroke="#00d9ff" strokeDasharray="24 18 4 14" opacity=".5" /><circle className="login-ring reverse" cx="150" cy="150" r="105" stroke="#00ff9c" strokeDasharray="5 11" opacity=".35" /><path d="M150 66 223 108 223 192 150 234 77 192 77 108Z" stroke="#00d9ff" strokeWidth="1.5" opacity=".6" /></svg></div>

        {/* Brand Identity */}
        <motion.div
          initial={{ opacity: 0, y: -12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, ease: motionTokens.ease.standard }}
          style={{ position: 'relative', zIndex: 10, display: 'flex', alignItems: 'center', gap: '14px' }}
        >
          <HoneynetLogo size={42} animated={true} />
          <div>
            <div
              className="mono"
              style={{
                fontSize: '18px',
                fontWeight: 800,
                letterSpacing: '0.1em',
                color: '#fff',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
              }}
            >
              HONEYNET
              <span className="soc-tag soc-tag-primary">BLACKGRID</span>
            </div>
            <div
              className="mono"
              style={{
                fontSize: '10px',
                color: '#00D9FF',
                letterSpacing: '0.1em',
                textTransform: 'uppercase',
              }}
            >
              Intelligent Security Operations Center
            </div>
          </div>
        </motion.div>

        {/* Hero Narrative */}
        <motion.div
          initial={{ opacity: 0, y: 18 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.65, delay: 0.12, ease: motionTokens.ease.standard }}
          style={{ position: 'relative', zIndex: 10, margin: 'auto 0', maxWidth: '610px' }}
        >
          <div className="soc-tag soc-tag-success" style={{ marginBottom: '20px', padding: '4px 10px' }}>
            <span style={{ width: '6px', height: '6px', backgroundColor: '#00FF9C', display: 'inline-block' }} />
            <span>MONITORING · ANALYSIS · INVESTIGATION</span>
          </div>

          <h1
            style={{
              fontSize: '38px',
              fontWeight: 700,
              lineHeight: 1.15,
              letterSpacing: '-0.02em',
              marginBottom: '16px',
              color: '#FFFFFF',
            }}
          >
            See suspicious activity. Understand the story.
          </h1>

          <p style={{ fontSize: '14px', color: '#8CA6B8', lineHeight: 1.6, marginBottom: '32px' }}>
            Honeynet observes activity on a decoy server, analyzes recorded behavior with machine learning, and helps security analysts investigate potential threats.
          </p>

          {/* Angular FUI Protocol Matrix */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(3, 1fr)',
              gap: '10px',
              padding: '14px',
              background: 'rgba(6, 13, 20, 0.88)',
              border: '1px solid rgba(0, 217, 255, 0.24)',
              position: 'relative',
            }}
          >
            <span className="hud-corner-bracket hud-top-left" />
            <span className="hud-corner-bracket hud-bottom-right" />

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Terminal size={16} style={{ color: '#00D9FF', flexShrink: 0 }} />
              <div className="mono">
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#fff' }}>COWRIE SSH</div>
                <div style={{ fontSize: '9.5px', color: '#00FF9C' }}>TELEMETRY SOURCE</div>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Activity size={16} style={{ color: '#00D9FF', flexShrink: 0 }} />
              <div className="mono">
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#fff' }}>RANDOM FOREST</div>
                <div style={{ fontSize: '9.5px', color: '#00D9FF' }}>SUPERVISED ML</div>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <ShieldCheck size={16} style={{ color: '#00FF9C', flexShrink: 0 }} />
              <div className="mono">
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#fff' }}>RBAC VAULT</div>
                <div style={{ fontSize: '9.5px', color: '#8CA6B8' }}>ARGON2ID + TOTP</div>
              </div>
            </div>
          </div>
        </motion.div>

        <div
          className="mono"
          style={{
            position: 'relative',
            zIndex: 10,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            fontSize: '10.5px',
            color: '#526B7D',
          }}
        >
          <span>HONEYNET // SECURITY MONITORING</span>
          <span>AUTHORIZED ACCESS</span>
        </div>
      </div>

      {/* RIGHT PANEL: Angular HUD Authentication Panel */}
      <div className="login-right-panel"
        style={{
          flex: '1 1 44%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: '40px 32px',
          position: 'relative',
        }}
      >
        <motion.div
          initial={{ opacity: 0, scale: 0.98, y: 12 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          transition={{ duration: 0.4, ease: motionTokens.ease.standard }}
          className="hud-panel"
          style={{
            width: '100%',
            maxWidth: '420px',
            padding: '32px 28px',
            borderColor: 'rgba(0, 217, 255, 0.3)',
            background: 'rgba(6, 13, 20, 0.94)',
          }}
        >
          <span className="hud-corner-bracket hud-top-left" />
          <span className="hud-corner-bracket hud-top-right" />
          <span className="hud-corner-bracket hud-bottom-left" />
          <span className="hud-corner-bracket hud-bottom-right" />

          <div style={{ marginBottom: '24px' }}>
            <div className="mono" style={{ fontSize: '10px', color: '#00D9FF', letterSpacing: '0.1em', marginBottom: '4px' }}>
              // SECURE ACCESS
            </div>
            <h2 style={{ fontSize: '21px', fontWeight: 700, color: '#fff', marginBottom: '6px' }}>
              Sign in to Honeynet
            </h2>
            <p style={{ fontSize: '12.5px', color: '#8CA6B8' }}>
              Use the account provided by your administrator.
            </p>
          </div>

          <AnimatePresence>
            {error && (
              <motion.div
                initial={{ opacity: 0, height: 0, marginBottom: 0 }}
                animate={{ opacity: 1, height: 'auto', marginBottom: 16 }}
                exit={{ opacity: 0, height: 0, marginBottom: 0 }}
                className="mono"
                style={{
                  padding: '10px 12px',
                  backgroundColor: 'rgba(255, 49, 88, 0.12)',
                  border: '1px solid rgba(255, 49, 88, 0.45)',
                  color: '#FF3158',
                  fontSize: '11px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '8px',
                }}
              >
                <ShieldAlert size={15} style={{ flexShrink: 0 }} />
                <span>{error}</span>
              </motion.div>
            )}
          </AnimatePresence>

          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div>
              <label
                htmlFor="login-username"
                className="mono"
                style={{
                  display: 'block',
                  fontSize: '10.5px',
                  fontWeight: 700,
                  color: '#8CA6B8',
                  marginBottom: '6px',
                  letterSpacing: '0.08em',
                }}
              >
                USERNAME
              </label>
              <div style={{ position: 'relative' }}>
                <div style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: '#526B7D' }}>
                  <User size={15} />
                </div>
                <input
                  id="login-username"
                  autoComplete="username"
                  type="text"
                  required
                  placeholder="Your username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  disabled={loading}
                  className="soc-input"
                  style={{ width: '100%', padding: '10px 12px 10px 38px', fontSize: '12.5px' }}
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="mono"
                style={{
                  display: 'block',
                  fontSize: '10.5px',
                  fontWeight: 700,
                  color: '#8CA6B8',
                  marginBottom: '6px',
                  letterSpacing: '0.08em',
                }}
              >
                PASSWORD
              </label>
              <div style={{ position: 'relative' }}>
                <div style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: '#526B7D' }}>
                  <Lock size={15} />
                </div>
                <input
                  id="login-password"
                  autoComplete="current-password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={loading}
                  className="soc-input"
                  style={{ width: '100%', padding: '10px 38px 10px 38px', fontSize: '12.5px' }}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  style={{
                    position: 'absolute',
                    right: '12px',
                    top: '50%',
                    transform: 'translateY(-50%)',
                    background: 'none',
                    border: 'none',
                    color: '#526B7D',
                    cursor: 'pointer',
                  }}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>

            <AnimatePresence>
              {requiresTotp && (
                <motion.div
                  initial={{ opacity: 0, height: 0 }}
                  animate={{ opacity: 1, height: 'auto' }}
                  exit={{ opacity: 0, height: 0 }}
                >
                  <label
                    htmlFor="login-totp"
                    className="mono"
                    style={{
                      display: 'block',
                      fontSize: '10.5px',
                      fontWeight: 700,
                      color: '#00D9FF',
                      marginBottom: '6px',
                      letterSpacing: '0.08em',
                    }}
                  >
                    AUTHENTICATOR CODE
                  </label>
                  <div style={{ position: 'relative' }}>
                    <div style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: '#00D9FF' }}>
                      <KeyRound size={15} />
                    </div>
                    <input
                      type="text"
                      id="login-totp"
                      autoComplete="one-time-code"
                      inputMode="numeric"
                      required
                      pattern="[0-9]{6}"
                      maxLength={6}
                      placeholder="000000"
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                      disabled={loading}
                      className="soc-input"
                      style={{
                        width: '100%',
                        padding: '10px 12px 10px 38px',
                        color: '#00D9FF',
                        fontSize: '15px',
                        letterSpacing: '0.25em',
                        borderColor: 'rgba(0, 217, 255, 0.5)',
                      }}
                    />
                  </div>
                </motion.div>
              )}
            </AnimatePresence>

            <motion.button
              type="submit"
              disabled={loading}
              whileHover={{ scale: 1.01 }}
              whileTap={{ scale: 0.99 }}
              className="mono"
              style={{
                marginTop: '6px',
                padding: '11px 16px',
                borderRadius: '2px',
                border: '1px solid #00D9FF',
                background: 'rgba(0, 217, 255, 0.14)',
                color: '#00D9FF',
                fontWeight: 700,
                fontSize: '12px',
                letterSpacing: '0.08em',
                textTransform: 'uppercase',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '8px',
                cursor: loading ? 'not-allowed' : 'pointer',
              }}
            >
              {loading ? (
                <>
                  <Loader2 size={15} className="spin" />
                  <span>VERIFYING CREDENTIALS...</span>
                </>
              ) : (
                <>
                  <span>SIGN IN</span>
                  <ArrowRight size={14} />
                </>
              )}
            </motion.button>
          </form>

          <div className="login-help"><strong>Three account experiences</strong><p>Viewer: interactive demo and overview.</p><p>Analyst: BLACKGRID threat investigation.</p><p>Administrator: account management and audit logs.</p><p>Your account role is assigned by the server. Ask your administrator for access; never share your password or authenticator code.</p></div>
        </motion.div>
      </div>
    </div>
    </MotionConfig>
  );
};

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
