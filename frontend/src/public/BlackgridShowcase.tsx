import { useEffect,useRef,useState } from 'react';
import { motion,useReducedMotion } from 'motion/react';
import { Activity,ArrowUpRight,BrainCircuit,ChevronLeft,ChevronRight,Layers3,Search } from 'lucide-react';
import { sampleEvents, sampleSession } from './sampleSession';
import { siteConfig } from './siteConfig';

const views=[
  {id:'monitoring',title:'Threat Monitoring',Icon:Activity,description:'The feed groups three moments from one visitor. Start with the failed logins and compare them with what happened next.',points:['Event context','Session records','Observation patterns']},
  {id:'investigations',title:'Investigations',Icon:Search,description:'Reconstruct the visit in order. The visitor checked the account and hostname before disconnecting.',points:['Session records','Behavioral features','Decision scores']},
  {id:'classifier',title:'ML Classifier',Icon:BrainCircuit,description:'A classifier might suggest discovery. Check the underlying commands before accepting a label. This example uses a scripted suggestion.',points:['Suggested labels','Review indicators','Evaluation context']},
] as const;

type View = (typeof views)[number];

function SampleView({view}: {view: View}) {
  return <div className="tour-example" role="group" aria-label={view.title + ' example'}>
    <div className="tour-heading"><span>{sampleSession.id} / {sampleSession.protocol}</span><span>Sample data</span></div>
    {view.id === 'monitoring' && <>
      <div className="tour-metrics">
        <div><strong>03</strong>Failed logins</div>
        <div><strong>02</strong>Host checks</div>
        <div><strong>18s</strong>Visit length</div>
      </div>
      {sampleEvents.map(event => <div key={event.id} className="tour-row">
        <time>{event.time}</time><span>{event.summary}</span>
        <small className={'event-' + event.color}>{event.level}</small>
      </div>)}
    </>}
    {view.id === 'investigations' && <ol className="tour-trace">
      {sampleEvents.map(event => <li key={event.id}>
        <time>{event.time}</time><span>{event.summary}</span><code>{event.evidence}</code>
      </li>)}
    </ol>}
    {view.id === 'classifier' && <>
      <div className="tour-label"><BrainCircuit size={31} aria-hidden="true" />
        <div>Suggested behavior<strong>Possible discovery</strong></div>
      </div>
      <div className="tour-row"><span>Observed commands</span><code>{sampleEvents[1].evidence}</code></div>
      <div className="tour-row"><span>Alternative explanation</span><span>Routine host check</span></div>
      <div className="tour-row"><span>Decision</span><strong>Needs analyst review</strong></div>
    </>}
  </div>;
}

// Keep a labeled sample in place until an explicitly configured local capture loads.
function Capture({source, view}: {source?:string; view: View}) {
  const [ready, setReady] = useState(false);
  return <>
    <div className="showcase-capture" data-image-state={ready ? 'ready' : 'sample'}>
      {source && <img className="approved-dashboard-shot" src={source} alt={view.title + ' — BLACKGRID screenshot'}
        width={1200} height={675} loading="lazy" decoding="async" onLoad={() => setReady(true)} onError={() => setReady(false)} />}
      {!ready && <SampleView view={view} />}
    </div>
    <div className="frame-caption">
      <span>BLACKGRID / {view.title.toUpperCase()}</span>
      {ready && source ? <a href={source} target="_blank" rel="noopener noreferrer" className="showcase-image-link"
        aria-label={'Open '+view.title+' screenshot in new tab'}>View full image <ArrowUpRight size={14} aria-hidden="true"/></a> : <span>ILLUSTRATION</span>}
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
          <div className="frame-chrome"><div className="chrome-dots" aria-hidden="true"><i/><i/><i/></div><span>BLACKGRID / TOUR</span><Layers3 className="frame-zoom" size={15} aria-hidden="true"/></div>
          <div className="showcase-spotlight" aria-hidden="true"/>
          <motion.div key={view.id} className="showcase-view" data-view={view.id} initial={reduced?false:{opacity:.92,y:4}} animate={{opacity:1,y:0}} transition={{duration:reduced?0:.28}}>
            <Capture source={source} view={view}/>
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
    <p className="showcase-integrity">This tour runs locally and has no connection to the live workspace.</p>
  </div>;
}
