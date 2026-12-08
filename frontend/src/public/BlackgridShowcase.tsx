import { useEffect,useRef,useState } from 'react';
import { motion,useReducedMotion } from 'motion/react';
import { Activity,ArrowUpRight,BrainCircuit,ChevronLeft,ChevronRight,Layers3,Search,ScanLine } from 'lucide-react';
import { siteConfig } from './siteConfig';

const views=[
  {id:'monitoring',title:'Threat Monitoring',Icon:Activity,description:'Review recorded events and session context to understand observed interactions.',points:['Event context','Session records','Observation patterns']},
  {id:'investigations',title:'Investigations',Icon:Search,description:'Inspect reconstructed sessions, behavioral features and suggested labels before drawing conclusions.',points:['Session records','Behavioral features','Decision scores']},
  {id:'classifier',title:'ML Classifier',Icon:BrainCircuit,description:'Explore suggested behavioral labels, synthetic evaluation reports and feature-distribution checks. Scores are uncalibrated.',points:['Suggested labels','Review indicators','Evaluation context']},
] as const;

type ImageState='placeholder'|'loading'|'ready'|'unavailable';

// Only optional, explicitly configured local images are rendered.
// A supplied image is not automatically verified or sanitized.
function Capture({source,title}:{source?:string;title:string}){
  const [state,setState]=useState<ImageState>(source?'loading':'placeholder');
  return <>
    <div className="showcase-capture" data-image-state={state}>
      {source&&state!=='unavailable'&&<img className="approved-dashboard-shot" src={source} alt={title+' — supplied BLACKGRID screenshot'} width={1200} height={675} loading="lazy" decoding="async" onLoad={()=>setState('ready')} onError={()=>setState('unavailable')}/>}
      {state!=='ready'&&<div className="screenshot-placeholder">
        <div className="placeholder-grid" aria-hidden="true"/>
        <div className="placeholder-icon"><ScanLine size={27} aria-hidden="true"/></div>
        <strong>{state==='loading'?'LOADING SUPPLIED CAPTURE':state==='unavailable'?'SCREENSHOT UNAVAILABLE':'SCREENSHOT NOT SUPPLIED'}</strong>
        <span>{state==='loading'?'Loading the configured local image.':'Approved '+title+' capture required.'}</span>
        <span className="showcase-placeholder-note">Visual placeholder · Not a deployed dashboard</span>
        <div className="placeholder-corner corner-tl"/><div className="placeholder-corner corner-tr"/><div className="placeholder-corner corner-bl"/><div className="placeholder-corner corner-br"/>
      </div>}
    </div>
    <div className="frame-caption">
      <span>BLACKGRID / {title.toUpperCase()}</span>
      {state==='ready'&&source?<a href={source} target="_blank" rel="noopener noreferrer" className="showcase-image-link" aria-label={'Open '+title+' screenshot in new tab'}>View full image <ArrowUpRight size={14} aria-hidden="true"/></a>:<span>{state==='loading'?'LOADING':state==='unavailable'?'UNAVAILABLE':'PLACEHOLDER'}</span>}
    </div>
  </>;
}

export function BlackgridShowcase(){
  const [index,setIndex]=useState(0);
  const root=useRef<HTMLDivElement>(null);
  const frame=useRef<HTMLDivElement>(null);
  const reduced=useReducedMotion();
  const view=views[index] ?? views[0],source=siteConfig.screenshots[view.id];
  const Icon=view.Icon;

  useEffect(()=>{
    const target=root.current,panel=frame.current;
    if(!target||!panel)return;
    const media=window.matchMedia('(min-width: 900px) and (hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)');
    const connection=(navigator as Navigator & {connection?:{saveData?:boolean}}).connection;
    let visible=false,raf=0,x=0,y=0,rx=0,ry=0;
    const eligible=()=>media.matches&&!connection?.saveData&&!document.hidden;
    const enabled=()=>eligible()&&visible;
    function neutral(){
      if(raf)cancelAnimationFrame(raf);
      raf=0;
      panel!.style.removeProperty('--tilt-x');panel!.style.removeProperty('--tilt-y');
      panel!.style.removeProperty('--spot-x');panel!.style.removeProperty('--spot-y');
      target!.dataset.perspective='idle';
    }
    function apply(){
      raf=0;
      if(!enabled()){neutral();return;}
      panel!.style.setProperty('--tilt-x',rx.toFixed(2)+'deg');
      panel!.style.setProperty('--tilt-y',ry.toFixed(2)+'deg');
      panel!.style.setProperty('--spot-x',x.toFixed(1)+'%');
      panel!.style.setProperty('--spot-y',y.toFixed(1)+'%');
      target!.dataset.perspective='active';
    }
    function move(e:PointerEvent){
      if(!eligible()||e.pointerType!=='mouse')return;
      // Measure the untransformed wrapper to avoid a feedback loop.
      const r=target!.getBoundingClientRect();
      if(r.width===0||r.height===0||r.bottom<=0||r.top>=innerHeight)return;
      // A real pointer event inside the visible wrapper may arrive before the
      // asynchronous IntersectionObserver callback after a scroll.
      visible=true;
      x=Math.max(0,Math.min(100,(e.clientX-r.left)/r.width*100));
      y=Math.max(0,Math.min(100,(e.clientY-r.top)/r.height*100));
      rx=(50-y)*.075;ry=(x-50)*.09;
      if(!raf)raf=requestAnimationFrame(apply);
    }
    const observer=new IntersectionObserver(entries=>{
      visible=Boolean(entries[0]?.isIntersecting);
      if(!enabled())neutral();
    },{threshold:0});
    observer.observe(target);
    target.addEventListener('pointermove',move,{passive:true});
    target.addEventListener('pointerleave',neutral);
    media.addEventListener('change',neutral);
    document.addEventListener('visibilitychange',neutral);
    return()=>{
      observer.disconnect();target.removeEventListener('pointermove',move);target.removeEventListener('pointerleave',neutral);
      media.removeEventListener('change',neutral);document.removeEventListener('visibilitychange',neutral);neutral();
    };
  },[]);

  const select=(next:number)=>setIndex((next+views.length)%views.length);
  return <div className="blackgrid-showcase">
    <div className="showcase-selector" role="group" aria-label="BLACKGRID product views">
      {views.map(({id,title,Icon:ViewIcon},i)=><button key={id} type="button" aria-pressed={index===i} className={'showcase-option '+(index===i?'selected':'')} onClick={()=>select(i)}><ViewIcon size={16} aria-hidden="true"/><span>{title}</span></button>)}
    </div>
    <motion.div className="showcase-entrance" initial={false} whileInView={reduced?undefined:{y:[8,0],opacity:[.94,1]}} viewport={{once:true,amount:.2}} transition={{duration:.65,ease:'easeOut'}}>
      <div ref={root} className="product-frame-wrap showcase-perspective" data-perspective="idle">
        <div className="product-frame-glow" aria-hidden="true"/>
        <div ref={frame} className="product-frame showcase-product-frame">
          <div className="frame-chrome"><div className="chrome-dots" aria-hidden="true"><i/><i/><i/></div><span>BLACKGRID / PRODUCT SHOWCASE</span><Layers3 className="frame-zoom" size={15} aria-hidden="true"/></div>
          <div className="showcase-spotlight" aria-hidden="true"/>
          <motion.div key={view.id} className="showcase-view" data-view={view.id} initial={reduced?false:{opacity:.92,y:4}} animate={{opacity:1,y:0}} transition={{duration:reduced?0:.28}}>
            <Capture source={source} title={view.title}/>
          </motion.div>
        </div>
      </div>
    </motion.div>
    <div className="showcase-description">
      <div className="showcase-description-head">
        <span className="showcase-view-icon"><Icon size={20} aria-hidden="true"/></span>
        <div className="showcase-view-copy" aria-live="polite" aria-atomic="true"><span className="showcase-view-index">VIEW 0{index+1} / 0{views.length}</span><h3>{view.title}</h3><p>{view.description}</p></div>
      </div>
      <div className="showcase-navigation">
        <ul aria-label="Product view concepts">{view.points.map(point=><li key={point}>{point}</li>)}</ul>
        <div className="showcase-arrows"><button type="button" aria-label="Previous product view" onClick={()=>select(index-1)}><ChevronLeft size={19} aria-hidden="true"/></button><button type="button" aria-label="Next product view" onClick={()=>select(index+1)}><ChevronRight size={19} aria-hidden="true"/></button></div>
      </div>
    </div>
    <p className="showcase-integrity">Static product tour · No live workspace, telemetry, account session or backend connection.</p>
  </div>;
}
