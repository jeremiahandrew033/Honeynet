import { useEffect, useRef, useState } from 'react';
import { Activity, ChevronRight, Layers3, Radio, RotateCcw, Search } from 'lucide-react';

type Phase = 'ready' | 'running' | 'complete' | 'static';
const stages = [
  {number:'01',title:'Observe',text:'Decoy services create a controlled point of observation.',Icon:Radio},
  {number:'02',title:'Collect',text:'Activity becomes structured telemetry for review.',Icon:Layers3},
  {number:'03',title:'Understand',text:'Related behaviors can be grouped into patterns.',Icon:Activity},
  {number:'04',title:'Investigate',text:'Analysts follow context, evidence, and uncertainty.',Icon:Search},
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
    {kind==='honey'&&<>
      <div className="honey-node"><Radio size={19}/></div>
      <span className="cap-line line-a"/><span className="cap-line line-b"/>
      <span className="cap-node node-a"/><span className="cap-node node-b"/>
      <span className="cap-signal signal-a"/><span className="cap-signal signal-b"/>
      <span className="cap-tag">DECOY SERVICE</span>
    </>}
    {kind==='behavior'&&<>
      <div className="behavior-rings"><i/><i/><i/><b/><span className="behavior-sweep"/></div>
      <span className="behavior-tag">PATTERN GROUP</span><span className="behavior-path"/>
    </>}
    {kind==='investigation'&&<>
      <div className="timeline"><i/><i/><i/><i/></div>
      <div className="timeline-card"><span>EVENT CONTEXT</span><b/><b/><b/></div>
    </>}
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
      <span className="story-pipeline-description">ILLUSTRATIVE SIGNAL JOURNEY</span>
      {phase!=='static'&&<button type="button" className="button button-quiet story-replay" aria-label="Replay illustrative pipeline" aria-disabled={phase==='running'} onClick={()=>{if(phase!=='running')replay();}}><RotateCcw size={15} aria-hidden="true"/> {phase==='running'?'Signal in progress':'Replay signal'}</button>}
    </div>
  </div>;
}
