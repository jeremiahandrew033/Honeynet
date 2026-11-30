import React, { useState } from 'react';
import { ShieldAlert, Lock, User, Eye, EyeOff, KeyRound, Loader2 } from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';
import { login, setAuthToken } from './api';
import { motionTokens } from './motion';

interface LoginProps {
  onSuccess: (operator: { username: string; role: string }) => void;
}

export const LoginView: React.FC<LoginProps> = ({ onSuccess }) => {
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
    <div style={{
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      height: '100vh',
      width: '100vw',
      backgroundColor: '#06090e',
      backgroundImage: 'radial-gradient(circle at 50% 20%, rgba(14, 165, 233, 0.05) 0%, transparent 60%)',
      fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif'
    }}>
      <motion.div
        initial={{ opacity: 0, y: 16, scale: 0.98 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.35, ease: motionTokens.ease.standard }}
        style={{
          width: '380px',
          backgroundColor: '#0c121d',
          border: '1px solid rgba(255, 255, 255, 0.09)',
          borderRadius: '8px',
          padding: '32px 28px',
          boxShadow: '0 16px 40px rgba(0, 0, 0, 0.6), 0 0 1px rgba(14, 165, 233, 0.3)',
          backdropFilter: 'blur(8px)',
        }}
      >
        {/* Branding */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '24px' }}>
          <motion.div
            whileHover={{ scale: 1.05 }}
            style={{
              width: '34px',
              height: '34px',
              borderRadius: '7px',
              background: 'linear-gradient(135deg, #0ea5e9 0%, #06b6d4 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#fff',
              boxShadow: '0 0 12px rgba(14, 165, 233, 0.35)',
            }}
          >
            <ShieldAlert size={19} />
          </motion.div>
          <div>
            <div style={{ fontSize: '15px', fontWeight: 700, color: '#f1f5f9', letterSpacing: '0.04em' }}>
              HONEYNET
            </div>
            <div style={{ fontSize: '9.5px', color: '#06b6d4', fontFamily: 'monospace', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Intelligent Security Operations Center
            </div>
          </div>
        </div>

        {/* Error Feedback with Smooth Animation */}
        <AnimatePresence>
          {error && (
            <motion.div
              initial={{ opacity: 0, height: 0, y: -6 }}
              animate={{ opacity: 1, height: 'auto', y: 0 }}
              exit={{ opacity: 0, height: 0, y: -6 }}
              transition={{ duration: motionTokens.duration.component }}
              style={{
                backgroundColor: 'rgba(239, 68, 68, 0.12)',
                border: '1px solid rgba(239, 68, 68, 0.3)',
                borderRadius: '5px',
                padding: '9px 12px',
                fontSize: '11.5px',
                color: '#f87171',
                marginBottom: '16px',
                overflow: 'hidden',
              }}
            >
              {error}
            </motion.div>
          )}
        </AnimatePresence>

        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: '#94a3b8', marginBottom: '5px', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Username
            </label>
            <div style={{ position: 'relative' }}>
              <User size={14} style={{ position: 'absolute', left: '11px', top: '11px', color: '#64748b' }} />
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="operator_id"
                autoComplete="username"
                style={{
                  width: '100%',
                  backgroundColor: '#070a10',
                  border: '1px solid rgba(255, 255, 255, 0.1)',
                  borderRadius: '5px',
                  padding: '8px 12px 8px 34px',
                  color: '#f1f5f9',
                  fontSize: '12.5px',
                  outline: 'none',
                  transition: 'border-color 0.2s ease, box-shadow 0.2s ease',
                }}
                onFocus={(e) => {
                  e.target.style.borderColor = '#0ea5e9';
                  e.target.style.boxShadow = '0 0 0 1px #0ea5e9';
                }}
                onBlur={(e) => {
                  e.target.style.borderColor = 'rgba(255, 255, 255, 0.1)';
                  e.target.style.boxShadow = 'none';
                }}
              />
            </div>
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: '#94a3b8', marginBottom: '5px', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Password
            </label>
            <div style={{ position: 'relative' }}>
              <Lock size={14} style={{ position: 'absolute', left: '11px', top: '11px', color: '#64748b' }} />
              <input
                type={showPassword ? 'text' : 'password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                autoComplete="current-password"
                style={{
                  width: '100%',
                  backgroundColor: '#070a10',
                  border: '1px solid rgba(255, 255, 255, 0.1)',
                  borderRadius: '5px',
                  padding: '8px 34px 8px 34px',
                  color: '#f1f5f9',
                  fontSize: '12.5px',
                  outline: 'none',
                  transition: 'border-color 0.2s ease, box-shadow 0.2s ease',
                }}
                onFocus={(e) => {
                  e.target.style.borderColor = '#0ea5e9';
                  e.target.style.boxShadow = '0 0 0 1px #0ea5e9';
                }}
                onBlur={(e) => {
                  e.target.style.borderColor = 'rgba(255, 255, 255, 0.1)';
                  e.target.style.boxShadow = 'none';
                }}
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                tabIndex={-1}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                style={{
                  position: 'absolute',
                  right: '10px',
                  top: '9px',
                  background: 'none',
                  border: 'none',
                  color: '#64748b',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  padding: 0,
                  transition: 'color 0.15s ease',
                }}
              >
                {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>
          </div>

          {requiresTotp && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              transition={{ duration: motionTokens.duration.component }}
            >
              <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: '#06b6d4', marginBottom: '5px', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                Two-Factor Security Code (TOTP)
              </label>
              <div style={{ position: 'relative' }}>
                <KeyRound size={14} style={{ position: 'absolute', left: '11px', top: '11px', color: '#06b6d4' }} />
                <input
                  type="text"
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                  placeholder="000000"
                  style={{
                    width: '100%',
                    backgroundColor: '#070a10',
                    border: '1px solid rgba(6, 182, 212, 0.4)',
                    borderRadius: '5px',
                    padding: '8px 12px 8px 34px',
                    color: '#f1f5f9',
                    fontSize: '13px',
                    fontFamily: 'monospace',
                    letterSpacing: '0.25em',
                    outline: 'none',
                  }}
                  autoFocus
                />
              </div>
            </motion.div>
          )}

          <motion.button
            type="submit"
            disabled={loading}
            whileHover={!loading ? { scale: 1.01 } : {}}
            whileTap={!loading ? { scale: 0.98 } : {}}
            transition={{ duration: motionTokens.duration.micro }}
            style={{
              marginTop: '6px',
              padding: '9px 14px',
              borderRadius: '5px',
              border: 'none',
              background: loading ? 'rgba(14, 165, 233, 0.4)' : 'linear-gradient(135deg, #0ea5e9 0%, #0284c7 100%)',
              color: '#fff',
              fontSize: '12px',
              fontWeight: 600,
              cursor: loading ? 'not-allowed' : 'pointer',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '8px',
              boxShadow: '0 4px 12px rgba(14, 165, 233, 0.25)',
              transition: 'background 0.2s ease',
            }}
          >
            {loading ? (
              <>
                <motion.span
                  animate={{ rotate: 360 }}
                  transition={{ duration: 1, repeat: Infinity, ease: 'linear' }}
                  style={{ display: 'inline-flex' }}
                >
                  <Loader2 size={14} />
                </motion.span>
                <span>Authenticating Operator...</span>
              </>
            ) : (
              <span>Authenticate Session</span>
            )}
          </motion.button>
        </form>

        <div style={{ marginTop: '22px', borderTop: '1px solid rgba(255, 255, 255, 0.06)', paddingTop: '14px', textAlign: 'center' }}>
          <span style={{ fontSize: '10.5px', color: '#475569', letterSpacing: '0.02em' }}>
            Authorized SOC Personnel Only • Audit Logging Active
          </span>
        </div>
      </motion.div>
    </div>
  );
};
