import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { adminReauth, fetchSocAlerts, fetchSocCase, fetchSocAssignees, mutateSocCase, fetchDetectionPolicy, updateDetectionPolicy, fetchPolicyHistory, fetchIocs, createIoc, updateIoc, deleteIoc } from './api';
import type { OperatorIdentity, SocCase, CaseDetail, CaseStatus, CaseSeverity, CaseMutation, DetectionPolicy, PolicyHistory, IocRecord } from './api';
import './AlertWorkspace.css';

const statuses:CaseStatus[]=['OPEN','ACKNOWLEDGED','INVESTIGATING','RESOLVED','FALSE_POSITIVE'];
const severities:CaseSeverity[]=['INFO','WARNING','HIGH','CRITICAL'];
const transitions:Record<CaseStatus,CaseStatus[]>={OPEN:['ACKNOWLEDGED','INVESTIGATING','FALSE_POSITIVE'],ACKNOWLEDGED:['INVESTIGATING','RESOLVED','FALSE_POSITIVE'],INVESTIGATING:['RESOLVED','FALSE_POSITIVE'],RESOLVED:['OPEN'],FALSE_POSITIVE:['OPEN']};
const readable=(s:string)=>s.replaceAll('_',' ');
const isClosed=(s:CaseStatus)=>s==='RESOLVED'||s==='FALSE_POSITIVE';

function PolicyPanel({operator}:{operator:OperatorIdentity}){
  const [data,setData]=useState<DetectionPolicy|null>(null);
  const [reason,setReason]=useState('');
  const [password,setPassword]=useState('');
  const [code,setCode]=useState('');
  const [history,setHistory]=useState<PolicyHistory[]>([]);
  const [next,setNext]=useState<number|null>(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [message,setMessage]=useState('');
  const admin=operator.role==='admin';
  const refresh=useCallback(async()=>{
    try{setData(await fetchDetectionPolicy());if(admin){const r=await fetchPolicyHistory();setHistory(r.items);setNext(r.next_before);}setError('');}
    catch{setError('Unable to load detection policy.');}
  },[admin]);
  useEffect(()=>{
    const timer=window.setTimeout(()=>{void refresh();},0);
    return ()=>window.clearTimeout(timer);
  },[refresh]);
  async function save(e:FormEvent<HTMLFormElement>){
    e.preventDefault();if(!data||busy)return;setBusy(true);setError('');setMessage('');
    try{const {proof}=await adminReauth(password,code||undefined);setData(await updateDetectionPolicy(data,reason,proof));setReason('');setMessage('Policy saved. The next monitor pass uses this revision.');const r=await fetchPolicyHistory();setHistory(r.items);setNext(r.next_before);}
    catch{setError('Policy not confirmed. Check credentials, thresholds or revision, then reload. Use a fresh authenticator code.');}
    finally{setPassword('');setCode('');setBusy(false);}
  }
  const fields:[keyof DetectionPolicy['settings'],string,number,number,number][]=[
    ['login_attempts','Login attempts ≥',1,10000,1],['commands','Command count >',0,10000,1],['downloads','Download attempts >',0,10000,1],
    ['ml_suspicious_min','Suspicious score minimum',0,0.99,0.01],['ml_malicious','Malicious score minimum',0.01,1,0.01]];
  return <section className="soc-panel case-panel"><h2>Detection policy</h2>
    <p className="soc-subtitle">Changes apply to subsequent detection passes, including existing session evidence. Previously generated alerts are not rewritten. Scores are uncalibrated.</p>
    {error&&<p role="alert">{error}</p>}{message&&<p role="status">{message}</p>}
    {data&&<form onSubmit={save}><p>Policy revision {data.revision}</p><div className="case-fields">
      {fields.map(([key,label,min,max,step])=><label key={key}>{label}<input className="soc-select" type="number" min={min} max={max} step={step} required disabled={!admin||busy} value={data.settings[key]} onChange={e=>setData({...data,settings:{...data.settings,[key]:e.target.valueAsNumber}})}/></label>)}
      </div>{admin&&<><label>Reason for change<textarea className="soc-select" value={reason} onChange={e=>setReason(e.target.value)} required maxLength={1000}/></label><div className="case-fields"><label>Confirm password<input className="soc-select" type="password" autoComplete="current-password" value={password} required onChange={e=>setPassword(e.target.value)}/></label>{operator.totp_enabled&&<label>Fresh authenticator code<input className="soc-select" value={code} onChange={e=>setCode(e.target.value)} required pattern="[0-9]{6}" maxLength={6} inputMode="numeric" autoComplete="one-time-code"/></label>}</div><button className="viewer-button primary" disabled={busy}>Save policy</button></>}</form>}
    <button className="viewer-button" disabled={busy} onClick={()=>void refresh()}>Reload policy</button>
    {admin&&<section><h3>Policy audit history</h3>{history.length===0&&<p>No policy changes recorded.</p>}{history.map(h=><div className="case-history" key={h.revision}><strong>Revision {h.revision} · {h.actor_name}</strong><p>{h.reason}</p><small>{h.created_at} UTC</small><details><summary>Settings</summary><pre>{h.settings}</pre></details></div>)}{next&&<button className="viewer-button" onClick={()=>void fetchPolicyHistory(next).then(r=>{setHistory(old=>[...old,...r.items]);setNext(r.next_before);}).catch(()=>setError('Unable to load history.'))}>Older revisions</button>}</section>}
  </section>;
}

function IocPanel({operator}:{operator:OperatorIdentity}){
  const [iocs,setIocs]=useState<IocRecord[]>([]);
  const [indicator,setIndicator]=useState('');
  const [type,setType]=useState<IocRecord['indicator_type']>('ip');
  const [severity,setSeverity]=useState<CaseSeverity>('HIGH');
  const [notes,setNotes]=useState('');
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const admin=operator.role==='admin';
  const refresh=useCallback(async()=>{
    try{setIocs(await fetchIocs());setError('');}
    catch{setError('Unable to load IOC watchlist.');}
  },[]);
  useEffect(()=>{
    const timer=window.setTimeout(()=>{void refresh();},0);
    return ()=>window.clearTimeout(timer);
  },[refresh]);
  async function handleAdd(e:FormEvent<HTMLFormElement>){
    e.preventDefault();if(!indicator.trim()||busy)return;setBusy(true);setError('');
    try{await createIoc({indicator:indicator.trim(),indicator_type:type,severity,notes:notes.trim()});setIndicator('');setNotes('');await refresh();}
    catch(err){setError(err instanceof Error?err.message:'Unable to add IOC.');}
    finally{setBusy(false);}
  }
  async function handleSeverity(id:number,nextSev:CaseSeverity){
    setBusy(true);setError('');
    try{await updateIoc(id,{severity:nextSev});await refresh();}
    catch{setError('Unable to update IOC.');}
    finally{setBusy(false);}
  }
  async function handleDelete(id:number){
    setBusy(true);setError('');
    try{await deleteIoc(id);await refresh();}
    catch{setError('Unable to delete IOC (admin required).');}
    finally{setBusy(false);}
  }
  return <section className="soc-panel case-panel"><h2>IOC Watchlist</h2>
    <p className="soc-subtitle">Track verified indicators of compromise (IPs, domains, hashes, URLs, usernames). Analysts can create and update; Administrators can delete.</p>
    {error&&<p role="alert" className="case-error">{error}</p>}
    <form className="case-filters" onSubmit={handleAdd}>
      <label>Indicator<input className="soc-select" value={indicator} onChange={e=>setIndicator(e.target.value)} maxLength={256} required placeholder="e.g. 192.0.2.50"/></label>
      <label>Type<select className="soc-select" value={type} onChange={e=>setType(e.target.value as IocRecord['indicator_type'])}><option value="ip">IP</option><option value="domain">Domain</option><option value="hash">Hash</option><option value="url">URL</option><option value="username">Username</option></select></label>
      <label>Severity<select className="soc-select" value={severity} onChange={e=>setSeverity(e.target.value as CaseSeverity)}>{severities.map(s=><option key={s}>{s}</option>)}</select></label>
      <label>Notes<input className="soc-select" value={notes} onChange={e=>setNotes(e.target.value)} maxLength={500} placeholder="Context"/></label>
      <button className="viewer-button primary" type="submit" disabled={busy}>Add IOC</button>
    </form>
    <div className="soc-table-wrapper"><table className="soc-table"><thead><tr><th>Indicator</th><th>Type</th><th>Severity</th><th>Notes</th><th>Added By</th><th>Actions</th></tr></thead><tbody>
      {iocs.map(item=><tr key={item.id}><td className="mono">{item.indicator}</td><td>{item.indicator_type}</td><td><select className="soc-select" aria-label={'Severity for '+item.indicator} value={item.severity} disabled={busy} onChange={e=>void handleSeverity(item.id,e.target.value as CaseSeverity)}>{severities.map(s=><option key={s}>{s}</option>)}</select></td><td>{item.notes||'—'}</td><td>{item.created_by}</td><td>{admin?<button className="viewer-button" disabled={busy} onClick={()=>void handleDelete(item.id)}>Delete</button>:'—'}</td></tr>)}
    </tbody></table></div>
    {iocs.length===0&&<p className="case-panel">No IOCs recorded yet.</p>}
  </section>;
}

export function AlertWorkspace({operator,onChanged,onInspectSession}:{operator:OperatorIdentity;onChanged:()=>void;onInspectSession:(id:string)=>void}){
  const [severity,setSeverity]=useState('');
  const [status,setStatus]=useState('');
  const [search,setSearch]=useState('');
  const [applied,setApplied]=useState('');
  const [mine,setMine]=useState(false);
  const [cursor,setCursor]=useState<number|undefined>();
  const [next,setNext]=useState<number|null>(null);
  const [items,setItems]=useState<SocCase[]>([]);
  const [detail,setDetail]=useState<CaseDetail|null>(null);
  const [assignees,setAssignees]=useState<{id:number;username:string;role:string}[]>([]);
  const [assignee,setAssignee]=useState('');
  const [nextStatus,setNextStatus]=useState<CaseStatus>('ACKNOWLEDGED');
  const [nextSeverity,setNextSeverity]=useState<CaseSeverity>('HIGH');
  const [note,setNote]=useState('');
  const [busy,setBusy]=useState(false);
  const [loading,setLoading]=useState(true);
  const [error,setError]=useState('');
  const [showPolicy,setShowPolicy]=useState(false);
  const [showIocs,setShowIocs]=useState(false);
  const listGeneration=useRef(0);
  const refresh=useCallback(async()=>{
    const generation=++listGeneration.current;
    setLoading(true);setError('');
    const q=new URLSearchParams({limit:'25'});
    if(severity)q.set('severity',severity);if(status)q.set('state',status);if(applied)q.set('search',applied);if(mine)q.set('mine','true');if(cursor)q.set('before',String(cursor));
    try{const r=await fetchSocAlerts(q);if(generation===listGeneration.current){setItems(r.items);setNext(r.next_before);}}catch{if(generation===listGeneration.current)setError('Unable to load alerts.');}finally{if(generation===listGeneration.current)setLoading(false);}
  },[severity,status,applied,mine,cursor]);
  const invalidateList = useCallback(()=>{listGeneration.current++;},[]);
  useEffect(()=>{
    const timer=window.setTimeout(()=>{void refresh();},0);
    return ()=>{window.clearTimeout(timer);invalidateList();};
  },[refresh,invalidateList]);
  async function open(id:number){
    setBusy(true);setError('');
    try{const [d,a]=await Promise.all([fetchSocCase(id),fetchSocAssignees()]);setDetail(d);setAssignees(a);setAssignee(d.case.assignee_id===null?'':String(d.case.assignee_id));setNextStatus(transitions[d.case.status][0]);setNextSeverity(severities[Math.min(severities.indexOf(d.case.severity)+1,3)]);setNote('');}
    catch{setError('Unable to open investigation.');}finally{setBusy(false);}
  }
  async function act(payload:Omit<CaseMutation,'version'>){
    if(!detail||busy)return;setBusy(true);setError('');
    try{const d=await mutateSocCase(detail.case.id,{...payload,version:detail.case.version,note});setDetail(d);setNote('');setNextStatus(transitions[d.case.status][0]);setNextSeverity(severities[Math.min(severities.indexOf(d.case.severity)+1,3)]);await refresh();onChanged();}
    catch(e){setError(e instanceof Error&&e.message.includes('409')?'Alert changed or action is invalid. Reload the investigation before retrying.':'Action not confirmed. Check access and required notes.');}
    finally{setBusy(false);}
  }
  const resetCursor=()=>setCursor(undefined);
  const clearFilters=()=>{setSeverity('');setStatus('');setSearch('');setApplied('');setMine(false);resetCursor();};
  return <div className="alert-workspace">
    <div className="soc-page-header"><h1 className="soc-title">Security Alerts Log</h1><p className="soc-subtitle">Triage, assign and investigate recorded security alerts. Detector evidence is preserved.</p></div>
    <div className="case-toolbar"><button className="viewer-button" onClick={()=>{resetCursor();setSeverity("CRITICAL");setStatus("OPEN");setMine(false);setSearch("");setApplied("");}}>Open critical alerts</button><button className="viewer-button" aria-expanded={showPolicy} onClick={()=>setShowPolicy(!showPolicy)}>{showPolicy?'Hide detection policy':'Detection policy'}</button><button className="viewer-button" aria-expanded={showIocs} onClick={()=>setShowIocs(!showIocs)}>{showIocs?'Hide IOC watchlist':'IOC Watchlist'}</button><button className="viewer-button" disabled={loading} onClick={()=>void refresh()}>Refresh alerts</button></div>
    {showPolicy&&<PolicyPanel operator={operator}/>}
    {showIocs&&<IocPanel operator={operator}/>}
    <form className="case-filters" onSubmit={e=>{e.preventDefault();resetCursor();setApplied(search.trim());}}>
      <label>Severity<select className="soc-select" value={severity} onChange={e=>{resetCursor();setSeverity(e.target.value);}}><option value="">All severities</option>{severities.map(s=><option key={s}>{s}</option>)}</select></label>
      <label>Status<select className="soc-select" value={status} onChange={e=>{resetCursor();setStatus(e.target.value);}}><option value="">All statuses</option>{statuses.map(s=><option key={s} value={s}>{readable(s)}</option>)}</select></label>
      <label>Search<input className="soc-select" value={search} maxLength={128} onChange={e=>setSearch(e.target.value)} placeholder="IP, session or rule"/></label>
      <label className="case-check"><input type="checkbox" checked={mine} onChange={e=>{resetCursor();setMine(e.target.checked);}}/>Assigned to me</label><button className="viewer-button" type="submit">Apply search</button><button className="viewer-button" type="button" onClick={clearFilters}>Clear filters</button>
    </form>
    {error&&<p role="alert" className="case-error">{error}</p>}
    <section className="soc-panel" aria-busy={loading}><div className="soc-panel-header"><span className="soc-panel-title">Alert queue</span><span className="soc-panel-meta">{loading?'LOADING':items.length+' ON THIS PAGE'}</span></div>
      <div className="soc-table-wrapper"><table className="soc-table"><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Rule</th><th>Assignee</th><th>Source IP</th><th>Details</th><th>Action</th></tr></thead><tbody>{items.map(a=><tr key={a.id}><td>{a.id}</td><td><span className={'badge badge-'+a.severity.toLowerCase()}>{a.severity}</span></td><td>{readable(a.status)}</td><td>{a.alert_type}</td><td>{a.assignee_name||'Unassigned'}</td><td className="mono">{a.source_ip||'—'}</td><td className="case-evidence">{a.details}</td><td><button className="viewer-button" disabled={busy} onClick={()=>void open(a.id)}>Investigate #{a.id}</button></td></tr>)}</tbody></table></div>
      {!loading&&!error&&items.length===0&&<p className="case-panel">No alerts match these filters.</p>}
      <div className="case-toolbar"><button className="viewer-button" disabled={!cursor||loading} onClick={()=>setCursor(undefined)}>First page</button><button className="viewer-button" disabled={!next||loading} onClick={()=>setCursor(next??undefined)}>Older alerts</button></div>
    </section>
    {detail&&<section className="soc-panel case-panel" aria-label="Investigation detail"><div className="case-toolbar"><h2>Investigation #{detail.case.id}</h2><button className="viewer-button" disabled={busy} onClick={()=>void open(detail.case.id)}>Reload investigation</button><button className="viewer-button" onClick={()=>setDetail(null)} disabled={busy}>Close</button></div>
      <p>{readable(detail.case.status)} · {detail.case.severity} · Revision {detail.case.version}</p><p>Detector severity: {detail.case.detector_severity} · Session: {detail.case.session_id||'Unknown'} · Source: {detail.case.source_ip||'Unknown'}</p><h3>Original detector evidence</h3><p className="soc-subtitle">Recorded indicators support investigation; they do not establish malicious intent.</p><pre className="case-evidence">{detail.case.details}</pre>{detail.case.session_id&&<button className="viewer-button" disabled={busy} onClick={()=>{if(detail.case.session_id)onInspectSession(detail.case.session_id);}}>Inspect recorded session</button>}
      <label>Investigation note or reason<textarea className="soc-select" value={note} onChange={e=>setNote(e.target.value)} maxLength={2000} placeholder="Record evidence and reasoning. Do not enter credentials."/></label>
      <div className="case-fields">
        <label>Change status<select className="soc-select" value={nextStatus} onChange={e=>setNextStatus(e.target.value as CaseStatus)}>{transitions[detail.case.status].map(s=><option key={s} value={s}>{readable(s)}</option>)}</select><button className="viewer-button" disabled={busy||(['RESOLVED','FALSE_POSITIVE','OPEN'].includes(nextStatus)&&!note.trim())} onClick={()=>void act({action:'status',status:nextStatus})}>Update status</button></label>
        {!isClosed(detail.case.status)&&<><label>Assignee<select className="soc-select" value={assignee} onChange={e=>setAssignee(e.target.value)}><option value="">Unassigned</option>{assignees.map(a=><option key={a.id} value={a.id}>{a.username} ({a.role})</option>)}</select><button className="viewer-button" disabled={busy} onClick={()=>void act({action:'assign',assignee_id:assignee?Number(assignee):null})}>Save assignment</button></label>
        {detail.case.severity!=='CRITICAL'&&<label>Escalate to<select className="soc-select" value={nextSeverity} onChange={e=>setNextSeverity(e.target.value as CaseSeverity)}>{severities.slice(severities.indexOf(detail.case.severity)+1).map(s=><option key={s}>{s}</option>)}</select><button className="viewer-button" disabled={busy||!note.trim()} onClick={()=>void act({action:'escalate',severity:nextSeverity})}>Escalate severity</button></label>}</>}
      </div><button className="viewer-button primary" disabled={busy||!note.trim()} onClick={()=>void act({action:'note'})}>Add investigation note</button>
      <h3>Investigation history</h3>{detail.history.length===0&&<p>No analyst actions yet.</p>}{detail.history.map(h=><div key={h.id} className="case-history"><strong>{readable(h.action)} · {h.actor_name}</strong><p>{h.note||'No additional note.'}</p><small>{h.created_at} UTC</small><details><summary>Change details</summary><pre>{h.changes}</pre></details></div>)}{detail.next_history_before&&<button className="viewer-button" disabled={busy} onClick={()=>void fetchSocCase(detail.case.id,detail.next_history_before??undefined).then(d=>setDetail(previous=>previous&&previous.case.id===d.case.id&&previous.case.version===d.case.version?{...previous,history:[...previous.history,...d.history],next_history_before:d.next_history_before}:previous)).catch(()=>setError('Unable to load older actions.'))}>Older actions</button>}
    </section>}
  </div>;
}
