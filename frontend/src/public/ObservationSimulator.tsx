import { useEffect, useRef, useState } from 'react';
import { Activity, Check, CircleDot, Database, Fingerprint, Pause, Play, RotateCcw, Search, ShieldCheck, SkipForward } from 'lucide-react';
import type { SampleEvent } from './sampleSession';

type Phase = 'ready'|'running'|'paused'|'complete';
type Playback = {phase:Phase;completed:number};
const STEP_MS=750;
const steps = [
  {title:'Observe',Icon:Activity,prompt:'What did the decoy see?'},
  {title:'Collect',Icon:Database,prompt:'Which records belong together?'},
  {title:'Analyze',Icon:Fingerprint,prompt:'What pattern stands out?'},
  {title:'Prepare evidence',Icon:Search,prompt:'What should you compare?'},
  {title:'Analyst review',Icon:ShieldCheck,prompt:'What can you conclude?'},
] as const;

const ready:Playback={phase:'ready',completed:0};
const finished:Playback={phase:'complete',completed:steps.length};

export function ObservationSimulator({event}:{event:SampleEvent}){
  const root=useRef<HTMLElement>(null);
  const [playback,setPlayback]=useState<Playback>(ready);
  const [reduced,setReduced]=useState(()=>window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  const messages=event.steps;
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
  const announcement=complete?'Review complete. The evidence leaves one open question.':
    paused?'Simulation paused. Resume to continue.':
    running?steps[playback.completed].title+' — step '+(playback.completed+1)+' of '+steps.length+'.':
    'Run the simulation to reveal the observations.';

  return <section ref={root} className="observation-simulator" aria-labelledby="observation-title" data-simulation-state={playback.phase}>
    <header className="observation-heading">
      <div><p className="observation-kicker"><CircleDot size={13} aria-hidden="true"/> GUIDED REVIEW</p>
        <h3 id="observation-title">Trace the evidence</h3>
        <p>Review <strong>{event.title.toLowerCase()}</strong> in five steps.</p>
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
      {steps.map(({title,Icon,prompt},i)=>{
        const done=i<playback.completed;
        const current=(running||paused)&&i===playback.completed;
        return <li key={title} className="observation-step" data-state={done?'complete':current?playback.phase:'pending'} aria-current={current?'step':undefined}>
          <span className="observation-node">{done?<Check size={19} aria-hidden="true"/>:<Icon size={19} aria-hidden="true"/>}</span>
          <div className="observation-step-copy"><span className="observation-step-index">0{i+1} / {done?'COMPLETE':current?(running?'PROCESSING':'PAUSED'):'WAITING'}</span><h4>{title}</h4><p>{done || current ? messages[i] : prompt}</p></div>
        </li>;
      })}
    </ol>
    <div className="observation-outcome" data-complete={complete}>
      <ShieldCheck size={20} aria-hidden="true"/>
      <div><strong>{complete?'What would you check next?':'Sample review'}</strong>
      <p aria-live="polite" aria-atomic="true">{announcement}</p>
      {complete&&<p>{event.question}</p>}</div>
    </div>
  </section>;
}
