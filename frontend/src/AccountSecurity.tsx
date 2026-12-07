import { useState } from 'react';
import type { FormEvent } from 'react';
import { accountRestricted, beginTotp, changePassword, confirmTotp, regenerateRecoveryCodes } from './api';
import type { OperatorIdentity } from './api';
import { DemoBanner } from './LoginView';
import './RoleExperience.css';

type Mode = 'password' | 'totp' | 'recovery';
export function AccountSecurity({operator,demoMode,onBack,onSignOut,onComplete}: {operator:OperatorIdentity;demoMode:boolean;onBack:()=>void;onSignOut:()=>void;onComplete:()=>void}) {
  const [mode,setMode]=useState<Mode>(operator.must_change_password?'password':operator.must_enroll_totp?'totp':'password');
  const [password,setPassword]=useState('');
  const [next,setNext]=useState('');
  const [confirm,setConfirm]=useState('');
  const [code,setCode]=useState('');
  const [secret,setSecret]=useState('');
  const [recoveryCodes,setRecoveryCodes]=useState<string[]>([]);
  const [saved,setSaved]=useState(false);
  const [saving,setSaving]=useState(false);
  const [error,setError]=useState('');
  const restricted=accountRestricted(operator);
  const switchMode=(value:Mode)=>{setMode(value);setSecret('');setPassword('');setNext('');setConfirm('');setCode('');setError('');};
  const submit=async(e:FormEvent<HTMLFormElement>)=>{
    e.preventDefault();if(saving)return;
    if(mode==='password'&&(next!==confirm||next===password)){setError('Enter a different new password and matching confirmation.');return;}
    setSaving(true);setError('');
    try{
      if(mode==='password'){await changePassword(password,next,code||undefined);onComplete();}
      else if(mode==='recovery'){
        const result=await regenerateRecoveryCodes(password,code);
        setRecoveryCodes(result.recovery_codes);setSaved(false);setPassword('');setCode('');
      }
      else if(!secret){const result=await beginTotp(password);setSecret(result.secret);setPassword('');setCode('');}
      else {
        const result=await confirmTotp(code);
        setSecret('');setCode('');setSaved(false);setRecoveryCodes(result.recovery_codes);
      }
    }catch{setError(mode==='totp'&&secret?'Invalid or expired enrollment. Begin again.':'Unable to complete security action. Check your credentials and use a fresh authenticator code.');if(mode==='totp'&&secret){setSecret('');setCode('');}}
    finally{setSaving(false);}
  };
  if(recoveryCodes.length) return <main className="blackgrid-bg security-workspace">{demoMode&&<DemoBanner/>}<section className="iam-panel security-card">
    <h1>Save your recovery codes</h1>
    <p>Store these codes privately, separately from your password and authenticator. They are shown only once. One code with your password can recover your account; recovery invalidates the remaining codes and requires a new authenticator.</p>
    <div className="security-recovery-grid" aria-label="Recovery codes">{recoveryCodes.map(value=><code key={value}>{value}</code>)}</div>
    <label className="security-recovery-saved"><input type="checkbox" checked={saved} onChange={e=>setSaved(e.target.checked)}/> I have stored my recovery codes safely.</label>
    {mode==='totp'&&<p>Enrollment is complete. Wait for a new authenticator code before signing in again.</p>}
    <button type="button" className="viewer-button primary" disabled={!saved} onClick={()=>{setRecoveryCodes([]);if(mode==='totp')onComplete();else switchMode('password');}}>{mode==='totp'?'Continue to sign in':'Done'}</button>
  </section></main>;
  return <main className="blackgrid-bg security-workspace">{demoMode&&<DemoBanner/>}<section className="iam-panel security-card"><header className="iam-heading"><div><h1>Account security</h1><p>{operator.username}</p></div><button className="viewer-button" onClick={onSignOut}>Sign out</button></header>
    {restricted?<p role="status">Complete the required security step before accessing your dashboard. Operational analysts and administrators require two-factor authentication.</p>:<div className="iam-actions"><button className="viewer-button" onClick={onBack}>Back to dashboard</button><button className="viewer-button" onClick={()=>switchMode('password')}>Change password</button>{!operator.totp_enabled?<button className="viewer-button" onClick={()=>switchMode('totp')}>Enable 2FA</button>:<button className="viewer-button" onClick={()=>switchMode('recovery')}>Regenerate recovery codes</button>}</div>}
    <h2>{mode==='password'?'Change password':mode==='recovery'?'Replace recovery codes':'Set up authenticator'}</h2>
    {operator.totp_enabled&&!restricted&&<p>Two-factor authentication is enabled. Each authenticator code can be used only once. Keep a saved recovery code available.</p>}
    {mode==='recovery'&&<p>Generating new codes invalidates every existing recovery code. Confirm with your password and an unused authenticator code.</p>}
    <form className="admin-create" onSubmit={submit}>
      {!secret&&<label>{mode==='password'?'Current password':'Confirm your password'}<input type="password" autoComplete="current-password" required value={password} onChange={e=>setPassword(e.target.value)} disabled={saving}/></label>}
      {mode==='password'&&<><label>New password<input type="password" autoComplete="new-password" required minLength={12} maxLength={1024} value={next} onChange={e=>setNext(e.target.value)} disabled={saving}/></label><label>Confirm new password<input type="password" autoComplete="new-password" required minLength={12} maxLength={1024} value={confirm} onChange={e=>setConfirm(e.target.value)} disabled={saving}/></label></>}
      {mode==='totp'&&secret&&<div className="iam-panel"><p>In your authenticator app, add a time-based account for Honeynet using this setup key. Keep it private. The key expires in five minutes.</p><code className="security-key">{secret}</code><button type="button" className="viewer-button" onClick={()=>switchMode('totp')}>Start again</button></div>}
      {((mode==='password'&&operator.totp_enabled)||mode==='recovery'||(mode==='totp'&&secret))&&<label>Authenticator code<input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required maxLength={6} value={code} onChange={e=>setCode(e.target.value)} disabled={saving}/></label>}
      {error&&<p role="alert">{error}</p>}<button type="submit" className="viewer-button primary" disabled={saving}>{saving?'Working…':mode==='password'?'Save password':mode==='recovery'?'Replace recovery codes':secret?'Verify and enable 2FA':'Generate setup key'}</button>
    </form><p>Successful password changes and enrollment revoke all existing sessions. You will sign in again.</p></section></main>;
}
