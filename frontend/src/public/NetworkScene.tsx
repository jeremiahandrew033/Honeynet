import { useEffect, useRef, useState } from 'react';
import { Pause, Play, ScanLine } from 'lucide-react';

// Fixed illustrative topology. No operational sources, telemetry or randomness.
const NODES = [
  [90,138],[188,72],[292,125],[395,68],[512,118],[630,76],
  [131,270],[245,224],[356,280],[476,220],[583,292],[690,230],
  [77,398],[190,354],[304,430],[430,375],[555,435],[672,373],
  [166,530],[278,500],[392,560],[508,520],[629,560],[476,320],
] as const;
const EDGES = [[0,1],[1,2],[2,3],[3,4],[4,5],[0,6],[1,7],[2,7],[2,8],[3,9],[4,9],[4,10],[5,11],[6,7],[7,8],[8,9],[9,10],[10,11],[6,12],[7,13],[8,14],[8,15],[9,15],[10,16],[11,17],[12,13],[13,14],[14,15],[15,16],[16,17],[13,18],[14,19],[14,20],[15,20],[16,21],[16,22],[18,19],[19,20],[20,21],[21,22],[8,23],[9,23],[15,23],[10,23]] as const;
const SIGNAL_NODES = new Set([7,8,15]);
const ROUTES = [[1,7,8,23],[5,4,9,23],[18,13,14,15,23]] as const;
const DURATION = 4200; // Finite burst; no permanent animation loop.
const FRAME_MS = 1000/30;
const clamp = (n:number,lo:number,hi:number)=>Math.max(lo,Math.min(hi,n));
const baseOpacity = (i:number)=>i%4===0 ? .20 : .095;
const setAttribute=(element:Element,name:string,value:string)=>{if(element.getAttribute(name)!==value)element.setAttribute(name,value);};

export function NetworkScene(){
  const rootRef=useRef<HTMLDivElement>(null);
  const svgRef=useRef<SVGSVGElement>(null);
  const replayRef=useRef<(()=>void)|null>(null);
  const stopRef=useRef<(()=>void)|null>(null);
  const [paused,setPaused]=useState(false);
  const pausedRef=useRef(false);
  useEffect(()=>{
    const root=rootRef.current,svg=svgRef.current;
    const hero=root?.closest('.hero');
    if(!root||!svg||!hero)return;
    const mesh=svg.querySelector<SVGGElement>('.network-mesh')!;
    const links=Array.from(svg.querySelectorAll<SVGPathElement>('[data-edge]'));
    const nodes=Array.from(svg.querySelectorAll<SVGCircleElement>('[data-node]'));
    const pulses=Array.from(svg.querySelectorAll<SVGCircleElement>('[data-pulse]'));
    const hub=svg.querySelector<SVGCircleElement>('.network-hub-ring')!;
    const media=window.matchMedia('(min-width: 900px) and (hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)');
    const connection=(navigator as Navigator & {connection?:{saveData?:boolean}}).connection;
    let visible=false,frame=0,started=0,lastFrame=-Infinity,hasStarted=false;
    let pointer:{x:number;y:number}|null=null;
    let tx=0,ty=0;
    let lastPointer:{x:number;y:number}|null=null;
    let strengths=NODES.map(()=>0);
    const eligible=()=>media.matches&&!connection?.saveData;
    const allowed=()=>eligible()&&!pausedRef.current&&visible&&!document.hidden;

    function restore(){
      mesh.removeAttribute('transform');
      links.forEach((el,i)=>el.setAttribute('stroke-opacity',String(baseOpacity(i))));
      nodes.forEach((el,i)=>{
        el.setAttribute('r',String(i===23?3: SIGNAL_NODES.has(i)?4:2.3));
        el.setAttribute('fill-opacity',String((i===23||SIGNAL_NODES.has(i)) ? .95 : .5));
      });
      pulses.forEach(el=>el.setAttribute('opacity','0'));
      hub.setAttribute('r','38');hub.setAttribute('stroke-opacity','.28');
      tx=ty=0;lastPointer=null;strengths=NODES.map(()=>0);root!.dataset.pointer='idle';
    }
    function stop(){
      if(frame)cancelAnimationFrame(frame);
      frame=0;pointer=null;restore();
      root!.dataset.motionEligible=eligible()?'yes':'no';
      root!.dataset.motion=eligible()&&!pausedRef.current?'idle':'static';
    }
    function tick(now:number){
      frame=0;
      if(!allowed()){stop();return;}
      const elapsed=now-started;
      if(elapsed>DURATION){stop();return;}
      if(now-lastFrame<FRAME_MS){frame=requestAnimationFrame(tick);return;}
      lastFrame=now;
      const targetX=pointer?clamp((pointer.x-390)/390*8,-8,8):0;
      const targetY=pointer?clamp((pointer.y-320)/320*6,-6,6):0;
      tx+=(targetX-tx)*.22;ty+=(targetY-ty)*.22;
      setAttribute(mesh,'transform','translate('+tx.toFixed(2)+' '+ty.toFixed(2)+')');
      // Proximity changes only on a new pointer position, not on every pulse frame.
      if(pointer?.x!==lastPointer?.x||pointer?.y!==lastPointer?.y){
        const current=pointer;
        strengths=NODES.map(([x,y])=>current?Math.max(0,1-Math.hypot(x-current.x,y-current.y)/150):0);
        lastPointer=current;
        links.forEach((el,i)=>{
          const [a,b]=EDGES[i],strength=Math.max(strengths[a],strengths[b]);
          setAttribute(el,'stroke-opacity',(baseOpacity(i)+strength*.60).toFixed(3));
        });
        nodes.forEach((el,i)=>{
          const strength=strengths[i],base=i===23?3:SIGNAL_NODES.has(i)?4:2.3;
          setAttribute(el,'r',(base+strength*2.6).toFixed(2));
          setAttribute(el,'fill-opacity',String(Math.min(1,((i===23||SIGNAL_NODES.has(i)) ? .95 : .5)+strength*.5)));
        });
      }
      let hubStrength=strengths[23];
      pulses.forEach((el,i)=>{
        const phase=(elapsed-i*500)/2500;
        if(phase<0||phase>1){setAttribute(el,'opacity','0');return;}
        const route=ROUTES[i],pos=phase*(route.length-1),segment=Math.min(route.length-2,Math.floor(pos)),fraction=pos-segment;
        const [ax,ay]=NODES[route[segment]],[bx,by]=NODES[route[segment+1]];
        el.setAttribute('cx',String(ax+(bx-ax)*fraction));
        el.setAttribute('cy',String(ay+(by-ay)*fraction));
        el.setAttribute('opacity',String(Math.min(1,phase*15,(1-phase)*15)));
        if(phase>.85)hubStrength=Math.max(hubStrength,Math.sin((phase-.85)/.15*Math.PI));
      });
      setAttribute(hub,'r',(38+hubStrength*6).toFixed(2));
      setAttribute(hub,'stroke-opacity',(.28+hubStrength*.52).toFixed(3));
      frame=requestAnimationFrame(tick);
    }
    function begin(){
      if(!allowed())return;
      started=performance.now();lastFrame=-Infinity;
      root!.dataset.motionEligible='yes';
      root!.dataset.motion='running';
      if(!frame)frame=requestAnimationFrame(tick);
    }
    function onPointer(e:Event){
      if(!allowed())return;
      const event=e as PointerEvent;
      if(event.pointerType!=='mouse'&&event.pointerType!=='pen')return;
      const bounds=svg!.getBoundingClientRect();
      if(event.clientX<bounds.left+bounds.width*.18||event.clientX>bounds.right||event.clientY<bounds.top||event.clientY>bounds.bottom){onLeave();return;}
      const matrix=svg!.getScreenCTM();
      if(!matrix)return;
      const point=new DOMPoint(event.clientX,event.clientY).matrixTransform(matrix.inverse());
      pointer={x:point.x,y:point.y};root!.dataset.pointer='active';
      if(!frame||performance.now()-started>DURATION)begin();
    }
    function onLeave(){
      pointer=null;
      root!.dataset.pointer='idle';
      // Return to neutral promptly instead of continuing indefinitely.
      if(frame&&performance.now()-started>DURATION)stop();
    }
    function visibilityChanged(){
      root!.dataset.motionEligible=eligible()?'yes':'no';
      if(!allowed()){stop();return;}
      if(!hasStarted){hasStarted=true;begin();}
      else root!.dataset.motion=frame?'running':'idle';
    }
    const observer=new IntersectionObserver(entries=>{
      visible=entries[0]?.isIntersecting===true;
      visibilityChanged();
    },{threshold:0});
    observer.observe(root);
    hero.addEventListener('pointermove',onPointer,{passive:true});
    hero.addEventListener('pointerleave',onLeave);
    media.addEventListener('change',visibilityChanged);
    document.addEventListener('visibilitychange',visibilityChanged);
    replayRef.current=()=>{hasStarted=true;begin();};
    stopRef.current=stop;
    return()=>{
      observer.disconnect();
      hero.removeEventListener('pointermove',onPointer);
      hero.removeEventListener('pointerleave',onLeave);
      media.removeEventListener('change',visibilityChanged);
      document.removeEventListener('visibilitychange',visibilityChanged);
      replayRef.current=null;stopRef.current=null;stop();
    };
  },[]);

  function toggleMotion(){
    const next=!pausedRef.current;
    pausedRef.current=next;setPaused(next);
    if(next)stopRef.current?.();else replayRef.current?.();
  }

  return <div ref={rootRef} className="network-scene" data-motion="static" data-motion-eligible="no" data-pointer="idle">
    <div className="scene-orbit orbit-one" aria-hidden="true"/>
    <div className="scene-orbit orbit-two" aria-hidden="true"/>
    <svg ref={svgRef} className="network-svg" viewBox="0 0 780 640" fill="none" aria-hidden="true">
      <defs>
        <radialGradient id="scene-glow"><stop stopColor="#43e7ad" stopOpacity=".28"/><stop offset="1" stopColor="#43e7ad" stopOpacity="0"/></radialGradient>
        <filter id="signal-glow" x="-200%" y="-200%" width="500%" height="500%"><feGaussianBlur stdDeviation="3" result="blur"/><feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
      </defs>
      <circle cx="386" cy="312" r="205" fill="url(#scene-glow)"/>
      <g className="network-mesh">
        {EDGES.map(([a,b],i)=><path key={i} data-edge="" d={'M '+NODES[a].join(' ')+' L '+NODES[b].join(' ')} stroke="#9ef6d5" strokeOpacity={baseOpacity(i)} strokeWidth="1"/>)}
        {NODES.map(([cx,cy],i)=><circle key={i} data-node="" cx={cx} cy={cy} r={i===23?3:SIGNAL_NODES.has(i)?4:2.3} fill={i===23||SIGNAL_NODES.has(i)?'#a0f9d7':'#7ca99a'} fillOpacity={(i===23||SIGNAL_NODES.has(i)) ? .95 : .5}/>)}
        <path d="M 245 224 C 292 242 311 268 356 280 C 398 291 430 305 476 320" stroke="#b1f8dd" strokeWidth="1.4" strokeDasharray="4 8" opacity=".55"/>
        <circle className="network-hub-ring" cx="476" cy="320" r="38" stroke="#79ecc1" strokeOpacity=".28"/>
        <circle cx="476" cy="320" r="25" stroke="#79ecc1" strokeOpacity=".25" strokeDasharray="2 5"/>
        {ROUTES.map((_,i)=><circle key={i} data-pulse="" cx="476" cy="320" r="3.6" fill="#d6fff0" opacity="0" filter="url(#signal-glow)"/>)}
      </g>
    </svg>
    <div className="scene-label label-top" aria-hidden="true"><span className="tiny-pulse"/> SYNTHETIC SIGNAL</div>
    <div className="scene-label label-bottom" aria-hidden="true">CONCEPTUAL NETWORK</div>
    <div className="scene-center-mark" aria-hidden="true"><div className="center-core"><ScanLine size={24} strokeWidth={1.3}/></div><span>BEHAVIORAL<br/>ANALYSIS</span></div>
    <button type="button" className="network-motion-control" aria-label={paused?'Resume network motion':'Pause network motion'} onClick={toggleMotion}>{paused?<Play size={13} aria-hidden="true"/>:<Pause size={13} aria-hidden="true"/>}{paused?'Resume motion':'Pause motion'}</button>
  </div>;
}
