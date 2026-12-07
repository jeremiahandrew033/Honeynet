import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Check, Copy, Eye, EyeOff, ShieldCheck, Smartphone } from 'lucide-react';
import { accountRestricted, beginTotp, changePassword, confirmTotp, regenerateRecoveryCodes } from './api';
import type { OperatorIdentity } from './api';
import { DemoBanner } from './LoginView';
import './RoleExperience.css';

type Mode = 'password' | 'totp' | 'recovery';
type Enrollment = {secret:string; qr:string; deadline:number};

export function AccountSecurity({operator,demoMode,onBack,onSignOut,onComplete}: {operator:OperatorIdentity;demoMode:boolean;onBack:()=>void;onSignOut:()=>void;onComplete:()=>void}) {
  const [mode,setMode]=useState<Mode>(operator.must_change_password?'password':operator.must_enroll_totp?'totp':'password');
  const [password,setPassword]=useState('');
  const [next,setNext]=useState('');
  const [confirm,setConfirm]=useState('');
  const [code,setCode]=useState('');
  const [enrollment,setEnrollment]=useState<Enrollment|null>(null);
  const [remaining,setRemaining]=useState(0);
  const [showSecret,setShowSecret]=useState(false);
  const [copyStatus,setCopyStatus]=useState('');
  const [recoveryCodes,setRecoveryCodes]=useState<string[]>([]);
  const [saved,setSaved]=useState(false);
  const [saving,setSaving]=useState(false);
  const [error,setError]=useState('');
  const codeInput=useRef<HTMLInputElement>(null);
  const restricted=accountRestricted(operator);

  function clearEnrollment(){
    setEnrollment(null);setRemaining(0);setShowSecret(false);setCopyStatus('');setCode('');
  }
  useEffect(()=>{if(enrollment&&!saving)codeInput.current?.focus();},[enrollment,saving]);
  useEffect(()=>{
    if(!enrollment)return;
    const tick=()=>{
      const seconds=Math.max(0,Math.ceil((enrollment.deadline-performance.now())/1000));
      setRemaining(seconds);
      if(seconds===0){
        setEnrollment(null);setShowSecret(false);setCopyStatus('');setCode('');
        setError('Setup expired. Generate a new QR code and replace the old authenticator entry.');
      }
    };
    const timer=window.setInterval(tick,250);
    return ()=>window.clearInterval(timer);
  },[enrollment]);
  const switchMode=(value:Mode)=>{setMode(value);clearEnrollment();setPassword('');setNext('');setConfirm('');setError('');};
  async function copySecret(){
    if(!enrollment||performance.now()>=enrollment.deadline)return;
    try{await navigator.clipboard.writeText(enrollment.secret);setCopyStatus('Setup key copied. Clear your clipboard after use.');}
    catch{setShowSecret(true);setCopyStatus('Clipboard unavailable. Select and copy the setup key manually.');}
  }
  const submit=async(e:FormEvent<HTMLFormElement>)=>{
    e.preventDefault();if(saving)return;
    if(mode==='password'&&(next!==confirm||next===password)){setError('Enter a different new password and matching confirmation.');return;}
    if(mode==='totp'&&enrollment&&performance.now()>=enrollment.deadline){clearEnrollment();setError('Setup expired. Generate a fresh QR code.');return;}
    setSaving(true);setError('');
    try{
      if(mode==='password'){await changePassword(password,next,code||undefined);onComplete();}
      else if(mode==='recovery'){
        const result=await regenerateRecoveryCodes(password,code);
        setRecoveryCodes(result.recovery_codes);setSaved(false);setPassword('');setCode('');
      }
      else if(!enrollment){
        const started=performance.now();
        const result=await beginTotp(password);
        const deadline=started+result.expires_in*1000;
        if(deadline<=performance.now()){setError('Setup expired. Generate a new QR code.');return;}
        setRemaining(Math.ceil((deadline-performance.now())/1000));
        setEnrollment({secret:result.secret,qr:result.qr_image,deadline});
        setPassword('');setCode('');setShowSecret(false);setCopyStatus('');
      }
      else {
        const result=await confirmTotp(code);
        clearEnrollment();setError('');setSaved(false);setRecoveryCodes(result.recovery_codes);
      }
    }catch{
      setError(mode==='totp'&&enrollment?'Enrollment was not confirmed. For security, generate a new QR code and replace the old authenticator entry.':'Unable to complete security action. Check your credentials and use a fresh authenticator code.');
      if(mode==='totp'&&enrollment)clearEnrollment();
    }
    finally{setSaving(false);}
  };
  if(recoveryCodes.length) return <main className="blackgrid-bg security-workspace">{demoMode&&<DemoBanner/>}<section className="iam-panel security-card">
    <div className="security-kicker"><ShieldCheck size={20} aria-hidden="true"/> ACCOUNT RECOVERY</div>
    <h1>Save your recovery codes</h1>
    <p>Store these codes privately, separately from your password and authenticator. They are shown only once. One code with your password can recover your account; recovery invalidates the remaining codes and requires a new authenticator.</p>
    <div className="security-recovery-grid" aria-label="Recovery codes">{recoveryCodes.map(value=><code key={value}>{value}</code>)}</div>
    <label className="security-recovery-saved"><input type="checkbox" checked={saved} onChange={e=>setSaved(e.target.checked)}/> I have stored my recovery codes safely.</label>
    {mode==='totp'&&<p>Enrollment is complete. Wait for a new authenticator code before signing in again.</p>}
    <button type="button" className="viewer-button primary" disabled={!saved} onClick={()=>{setRecoveryCodes([]);if(mode==='totp')onComplete();else switchMode('password');}}>{mode==='totp'?'Continue to sign in':'Done'}</button>
  </section></main>;
  return <main className="blackgrid-bg security-workspace">{demoMode&&<DemoBanner/>}<section className="iam-panel security-card">
    <div className="security-kicker"><ShieldCheck size={20} aria-hidden="true"/> HONEYNET / IDENTITY PROTECTION</div>
    <header className="iam-heading"><div><h1>Account security</h1><p>{operator.username}</p></div><button className="viewer-button" disabled={saving} onClick={onSignOut}>Sign out</button></header>
    {restricted?<p role="status">Complete the required security step before accessing your dashboard. Operational analysts and administrators require two-factor authentication.</p>:<div className="iam-actions"><button className="viewer-button" disabled={saving} onClick={onBack}>Back to dashboard</button><button className="viewer-button" disabled={saving} onClick={()=>switchMode('password')}>Change password</button>{!operator.totp_enabled?<button className="viewer-button" disabled={saving} onClick={()=>switchMode('totp')}>Enable 2FA</button>:<button className="viewer-button" disabled={saving} onClick={()=>switchMode('recovery')}>Regenerate recovery codes</button>}</div>}
    <h2>{mode==='password'?'Change password':mode==='recovery'?'Replace recovery codes':'Set up authenticator'}</h2>
    {mode==='totp'&&<ol className="security-steps" aria-label="Authenticator setup steps">
      <li aria-current={!enrollment?'step':undefined}><span>{enrollment?<Check size={14} aria-hidden="true"/>:'1'}</span>Confirm password</li>
      <li aria-current={enrollment?'step':undefined}><span>2</span>Scan & verify</li>
      <li><span>3</span>Save recovery codes</li>
    </ol>}
    {operator.totp_enabled&&!restricted&&<p>Two-factor authentication is enabled. Each authenticator code can be used only once. Keep a saved recovery code available.</p>}
    {mode==='recovery'&&<p>Generating new codes invalidates every existing recovery code. Confirm with your password and an unused authenticator code.</p>}
    <form className="admin-create" onSubmit={submit}>
      {!enrollment&&<label>{mode==='password'?'Current password':'Confirm your password'}<input type="password" autoComplete="current-password" required value={password} onChange={e=>setPassword(e.target.value)} disabled={saving}/></label>}
      {mode==='password'&&<><label>New password<input type="password" autoComplete="new-password" required minLength={12} maxLength={1024} value={next} onChange={e=>setNext(e.target.value)} disabled={saving}/></label><label>Confirm new password<input type="password" autoComplete="new-password" required minLength={12} maxLength={1024} value={confirm} onChange={e=>setConfirm(e.target.value)} disabled={saving}/></label></>}
      {mode==='totp'&&enrollment&&<div className="iam-panel security-enrollment">
        <div className="security-enrollment-head"><h3><Smartphone size={18} aria-hidden="true"/> Scan with your authenticator</h3><span className="security-expiry" role="timer" aria-label="Setup time remaining">{Math.floor(remaining/60)}:{String(remaining%60).padStart(2,'0')}</span></div>
        <p>Open Google Authenticator, Microsoft Authenticator or another time-based authenticator. Add an account, choose Scan QR code and scan this image.</p>
        <div className="security-qr-frame"><img src={enrollment.qr} alt="Private Honeynet authenticator setup QR code. Manual setup is available below." width={228} height={228} draggable={false}/></div>
        <p className="security-private">This QR code contains a private setup key. Never share it or include it in screenshots.</p>
        <div className="security-manual-actions">
          <button type="button" className="viewer-button" disabled={saving} aria-expanded={showSecret} onClick={()=>setShowSecret(!showSecret)}>{showSecret?<EyeOff size={16} aria-hidden="true"/>:<Eye size={16} aria-hidden="true"/>}{showSecret?'Hide setup key':'Show setup key'}</button>
          <button type="button" className="viewer-button" disabled={saving} onClick={()=>void copySecret()}><Copy size={16} aria-hidden="true"/> Copy setup key</button>
        </div>
        {showSecret&&<div className="security-manual"><p>Manual entry: Honeynet ({operator.username}) · Time-based</p><code className="security-key" aria-label="Manual setup key">{enrollment.secret}</code></div>}
        {copyStatus&&<p role="status">{copyStatus}</p>}
        <button type="button" className="viewer-button" disabled={saving} onClick={()=>switchMode('totp')}>Start again</button>
      </div>}
      {((mode==='password'&&operator.totp_enabled)||mode==='recovery'||(mode==='totp'&&enrollment))&&<label>Authenticator code<input ref={codeInput} className="security-otp" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required maxLength={6} value={code} onChange={e=>setCode(e.target.value.replace(/[^0-9]/g,'').slice(0,6))} disabled={saving}/></label>}
      {mode==='totp'&&enrollment&&<p className="security-code-hint">Enter the six-digit code shown in your authenticator app. Codes change every 30 seconds.</p>}
      {error&&<p role="alert" className="security-error">{error}</p>}
      <button type="submit" className="viewer-button primary" disabled={saving||(mode==='totp'&&!!enrollment&&code.length!==6)}>{saving?'Working…':mode==='password'?'Save password':mode==='recovery'?'Replace recovery codes':enrollment?'Verify and enable 2FA':'Generate setup key'}</button>
    </form><p>Successful password changes and enrollment revoke all existing sessions. You will sign in again.</p>
  </section></main>;
}
