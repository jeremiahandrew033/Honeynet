import { useEffect, useRef, useState } from 'react';
import { Activity, Check, CircleDot, Database, Fingerprint, Pause, Play, RotateCcw, Search, ShieldCheck, SkipForward } from 'lucide-react';

type Event = {id:string;type:string;title:string;source:string};
type Phase = 'ready'|'running'|'paused'|'complete';
type Playback = {phase:Phase;completed:number};
const STEP_MS=750;
const steps = [
  {title:'Observe',Icon:Activity},
  {title:'Collect',Icon:Database},
  {title:'Analyze',Icon:Fingerprint},
  {title:'Prepare evidence',Icon:Search},
  {title:'Analyst review',Icon:ShieldCheck},
] as const;

// Fixed, illustrative sequences. These are not actual detection rules, commands,
// model outputs, packet captures, or observed attacks.
function scenario(event:Event):string[]{
  const source='Synthetic interaction at '+event.source+'.';
  switch(event.type){
    case 'CREDENTIAL ATTEMPT':return [
      source,
      'Example authentication outcomes grouped into a sample session.',
      'Repeated unsuccessful sign-ins form a possible credential-probing pattern.',
      'Attach the example session context and authentication outcomes.',
      'Review the repeated-login pattern; intent is not established.',
    ];
    case 'RECONNAISSANCE':return [
      source,
      'Example service-check observations grouped into a sequence.',
      'Related discovery indicators form a possible reconnaissance pattern.',
      'Attach the sample observation order and service-check context.',
      'Review the sequence; ordinary discovery can look similar.',
    ];
    default:return [
      source,
      'Example request metadata organized into a sample session.',
      'An unexpected request path is flagged as an illustrative deviation.',
      'Attach the sample path context and recorded observation details.',
      'Review the deviation; an unusual request is not proof of an attack.',
    ];
  }
}

const ready:Playback={phase:'ready',completed:0};
const finished:Playback={phase:'complete',completed:steps.length};

export function ObservationSimulator({event}:{event:Event}){
  const root=useRef<HTMLElement>(null);
  const [playback,setPlayback]=useState<Playback>(ready);
  const [reduced,setReduced]=useState(()=>window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const messages=scenario(event);
  const running=playback.phase==='running';
  const complete=playback.phase==='complete';
  const paused=playback.phase==='paused';

  useEffect(()=>{
    const preference=window.matchMedia('(prefers-reduced-motion: reduce)');
    const update=()=>{
      setReduced(preference.matches);
      if(preference.matches)setPlayback(previous=>previous.phase==='running'||previous.phase==='paused'?finished:previous);
    };
    preference.addEventListener('change',update);
    return()=>preference.removeEventListener('change',update);
  },[]);

  useEffect(()=>{
    const element=root.current;
    if(!element)return;
    const suspend=()=>setPlayback(previous=>previous.phase==='running'?{...previous,phase:'paused'}:previous);
    const observer=new IntersectionObserver(entries=>{
      if(!entries[0]?.isIntersecting)suspend();
    },{threshold:0});
    observer.observe(element);
    const visibility=()=>{if(document.hidden)suspend();};
    document.addEventListener('visibilitychange',visibility);
    return()=>{observer.disconnect();document.removeEventListener('visibilitychange',visibility);};
  },[]);

  useEffect(()=>{
    if(!running)return;
    const timer=window.setTimeout(()=>{
      setPlayback(previous=>{
        if(previous.phase!=='running')return previous;
        const count=previous.completed+1;
        return count>=steps.length?finished:{phase:'running',completed:count};
      });
    },STEP_MS);
    return()=>window.clearTimeout(timer);
  },[running,playback.completed]);

  function play(){
    if(reduced||window.matchMedia('(prefers-reduced-motion: reduce)').matches){
      setPlayback(finished);
    }else if(running){
      setPlayback(previous=>({...previous,phase:'paused'}));
    }else if(paused){
      setPlayback(previous=>({...previous,phase:'running'}));
    }else{
      setPlayback({phase:'running',completed:0});
    }
  }
  const action=running?'Pause simulation':paused?'Resume simulation':complete?'Replay simulation':'Run simulation';
  const ActionIcon=running?Pause:complete?RotateCcw:Play;
  const announcement=complete?'Simulation complete. Example evidence is ready for review. No threat has been confirmed.':
    paused?'Simulation paused. Resume to continue.':
    running?steps[playback.completed].title+' — step '+(playback.completed+1)+' of '+steps.length+'.':
    'Ready to simulate the selected sample.';

  return <section ref={root} className="observation-simulator" aria-labelledby="observation-title" data-simulation-state={playback.phase}>
    <header className="observation-heading">
      <div><p className="observation-kicker"><CircleDot size={13} aria-hidden="true"/> GUIDED SYNTHETIC SCENARIO</p>
        <h3 id="observation-title">Follow the signal.</h3>
        <p>Selected example: <strong>{event.title}</strong>. Run a scripted illustration of the observation workflow.</p>
      </div>
      <div className="observation-actions">
        <button type="button" className="button button-primary" onClick={play}><ActionIcon size={16} aria-hidden="true"/>{action}</button>
        {(running||paused)&&<button type="button" className="button button-quiet" onClick={()=>setPlayback(finished)}><SkipForward size={15} aria-hidden="true"/> Show result</button>}
        {playback.phase!=='ready'&&<button type="button" className="button button-quiet" onClick={()=>setPlayback(ready)}><RotateCcw size={15} aria-hidden="true"/> Reset sequence</button>}
      </div>
    </header>
    <div className="observation-progress">
      <label htmlFor="observation-progress">Observation sequence</label>
      <span>{playback.completed} / {steps.length}</span>
      <progress id="observation-progress" max={steps.length} value={playback.completed}/>
    </div>
    <ol className="observation-steps" aria-label="Illustrative observation stages">
      {steps.map(({title,Icon},i)=>{
        const done=i<playback.completed;
        const current=(running||paused)&&i===playback.completed;
        return <li key={title} className="observation-step" data-state={done?'complete':current?playback.phase:'pending'} aria-current={current?'step':undefined}>
          <span className="observation-node">{done?<Check size={19} aria-hidden="true"/>:<Icon size={19} aria-hidden="true"/>}</span>
          <div className="observation-step-copy"><span className="observation-step-index">0{i+1} / {done?'COMPLETE':current?(running?'PROCESSING':'PAUSED'):'WAITING'}</span><h4>{title}</h4><p>{done||current?messages[i]:'Awaiting the preceding stage.'}</p></div>
        </li>;
      })}
    </ol>
    <div className="observation-outcome" data-complete={complete}>
      <ShieldCheck size={20} aria-hidden="true"/>
      <div><strong>{complete?'Illustrative evidence ready for review':'Scripted observation only'}</strong>
      <p aria-live="polite" aria-atomic="true">{announcement}</p>
      {complete&&<p>{messages[4]} The event can be marked reviewed separately in the example queue above.</p>}</div>
    </div>
    <p className="observation-disclaimer">This is a deterministic client-side animation, not an attack, actual threat detection, a model prediction or live monitoring. No requests or credentials are involved.</p>
  </section>;
}
