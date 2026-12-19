import { useEffect, useRef, useState } from 'react';
import { Activity, ChevronRight, Layers3, Radio, RotateCcw, Search, Terminal, Server, FileClock, LogOut } from 'lucide-react';

type Phase = 'ready' | 'running' | 'complete' | 'static';
const stages = [
  {number:'01',title:'Observe',text:'A visitor connects to the SSH decoy.',Icon:Radio},
  {number:'02',title:'Collect',text:'The sensor timestamps each login and command.',Icon:Layers3},
  {number:'03',title:'Group',text:'A session ID links the events in order.',Icon:Activity},
  {number:'04',title:'Investigate',text:'An analyst checks the sequence for other explanations.',Icon:Search},
];

// Finite CSS-driven bursts. One automatic play per mounted illustration.
// No continuous frame loop, scroll interception, hidden content or network access.
function useStoryBurst(duration:number, replayOnInteraction=false){
  const element=useRef<HTMLDivElement>(null);
  const replay=useRef<()=>void>(()=>{});
  const [phase,setPhase]=useState<Phase>('ready');
  useEffect(()=>{
    const root=element.current;
    if(!root)return;
    const media=window.matchMedia('(prefers-reduced-motion: no-preference)');
    const hover=window.matchMedia('(hover: hover) and (pointer: fine)');
    const connection=(navigator as Navigator & {connection?:{saveData?:boolean}}).connection;
    let visible=false,played=false,running=false,timer:number|undefined;
    const eligible=()=>media.matches&&!connection?.saveData;
    function finish(){
      if(timer!==undefined)window.clearTimeout(timer);
      timer=undefined;running=false;
      setPhase(eligible()?(played?'complete':'ready'):'static');
    }
    function start(){
      if(!eligible()||!visible||document.hidden||running)return;
      played=true;running=true;
      setPhase('running');
      timer=window.setTimeout(finish,duration);
    }
    function visibilityChanged(){
      if(!eligible()||!visible||document.hidden){finish();return;}
      if(!played)start();
      else if(!running)setPhase('complete');
    }
    const observer=new IntersectionObserver(entries=>{
      visible=Boolean(entries[0]?.isIntersecting && entries[0].intersectionRatio>=.18);
      visibilityChanged();
    },{threshold:[0,.18]});
    const parent=root.closest('.capability-card');
    const pointer=()=>{if(hover.matches)start();};
    const focus=()=>{if(!document.hidden)start();};
    if(replayOnInteraction){
      parent?.addEventListener('pointerenter',pointer);
      parent?.addEventListener('focusin',focus);
    }
    observer.observe(root);
    media.addEventListener('change',visibilityChanged);
    document.addEventListener('visibilitychange',visibilityChanged);
    replay.current=start;
    visibilityChanged();
    return()=>{
      observer.disconnect();
      media.removeEventListener('change',visibilityChanged);
      document.removeEventListener('visibilitychange',visibilityChanged);
      parent?.removeEventListener('pointerenter',pointer);
      parent?.removeEventListener('focusin',focus);
      if(timer!==undefined)window.clearTimeout(timer);
      replay.current=()=>{};
    };
  },[duration,replayOnInteraction]);
  return {element,phase,replay:()=>replay.current()};
}

export function CapabilityArt({kind}:{kind:'honey'|'behavior'|'investigation'}){
  const {element,phase}=useStoryBurst(2100,true);
  return <div ref={element} className={'cap-art cap-art-'+kind} data-story-state={phase} aria-hidden="true">
    <svg viewBox="0 0 340 160" fill="none">
      {kind === 'honey' && <>
        <g stroke="currentColor">
          <path d="M64 80H275" opacity=".45" strokeDasharray="4 5" />
          <path className="cap-flow" d="M65 80H275" strokeWidth="3" />
          <circle cx="170" cy="80" r="62" strokeDasharray="2 6" opacity=".45"/>
          <circle cx="170" cy="80" r="48" opacity=".38"/>
          <circle cx="170" cy="80" r="33" fill="#102f26" />
          <rect x="36" y="60" width="40" height="40" rx="8" fill="#0b1c19" />
          <rect x="264" y="60" width="40" height="40" rx="8" fill="#0b1c19" />
        </g>
        <Server x="154" y="64" width="32" height="32" />
        <Terminal x="44" y="68" /><Terminal x="272" y="68" />
        <text x="56" y="122">SSH</text><text x="284" y="122">TELNET</text>
      </>}
      {kind === 'behavior' && <>
        <g stroke="currentColor">
          <path d="M43 80H97L139 46H202L243 80H297 M97 80L139 114H202L243 80" opacity=".5" />
          <path className="cap-flow" d="M43 80H97L139 46H202L243 80H297" strokeWidth="3"/>
          <circle cx="43" cy="80" r="8" fill="#14342c"/><circle cx="297" cy="80" r="8" fill="#14342c"/>
          <rect x="120" y="28" width="100" height="36" rx="6" fill="#152a26" />
          <rect x="120" y="96" width="100" height="36" rx="6" fill="#152a26" />
        </g>
        <text x="170" y="51">whoami</text><text x="170" y="119">hostname</text>
      </>}
      {kind === 'investigation' && <>
        <path d="M74 74H266" stroke="currentColor" opacity=".45" />
        <path className="cap-flow" d="M74 74H266" stroke="currentColor" strokeWidth="3"/>
        {[Terminal,FileClock,LogOut].map((Icon,i) => <g key={i} transform={`translate(${74+i*96} 74)`}>
          <circle r={i===1?32:21} fill="#0e2923" stroke="currentColor" />
          <Icon x="-11" y="-11" width="22" height="22" />
          <text y="54">{['00s','09s','18s'][i]}</text>
        </g>)}
      </>}
    </svg>
  </div>;
}

export function PipelineVisual(){
  const {element,phase,replay}=useStoryBurst(3600);
  return <div ref={element} className="story-pipeline" data-story-state={phase}>
    <div className="pipeline-visual">
      <div className="story-pipeline-track" aria-hidden="true"><span className="story-pipeline-pulse"/></div>
      {stages.map(({number,title,text,Icon},index)=><div key={number} className="pipeline-step" data-stage={index}>
        <div className="pipeline-icon"><span className="step-number">{number}</span><Icon size={22} strokeWidth={1.4} aria-hidden="true"/></div>
        <h3>{title}</h3><p>{text}</p>
        {index<stages.length-1&&<ChevronRight className="mobile-step-arrow" size={17} aria-hidden="true"/>}
      </div>)}
    </div>
    <div className="story-pipeline-controls">
      <span className="story-pipeline-description">SAMPLE WORKFLOW</span>
      {phase!=='static'&&<button type="button" className="button button-quiet story-replay" aria-label="Replay illustrative pipeline" aria-disabled={phase==='running'} onClick={()=>{if(phase!=='running')replay();}}><RotateCcw size={15} aria-hidden="true"/> {phase==='running'?'Playing':'Replay flow'}</button>}
    </div>
  </div>;
}
