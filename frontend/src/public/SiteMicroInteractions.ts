import { useEffect,useState } from 'react';
import type { RefObject } from 'react';

// Keep the navigation and the sections tracked while scrolling in page order.
export const navigation = [
  { id: 'platform', label: 'Platform' },
  { id: 'how-it-works', label: 'How it works' },
  { id: 'demo', label: 'Demo' },
  { id: 'blackgrid', label: 'BLACKGRID' },
  { id: 'about', label: 'About' },
] as const;
export type Section = 'top' | (typeof navigation)[number]['id'];
const targetSelector='.magnetic-cta,.capability-card,.site-footer';

// One delegated, event-driven pointer handler. The interactive anchor itself
// never moves: only its inner contents translate, preserving the hit target.
export function useSiteMicroInteractions(ref:RefObject<HTMLDivElement|null>){
  const [activeSection,setActiveSection]=useState<Section>('top');
  useEffect(()=>{
    const root=ref.current;
    if(!root)return;
    const progress=root.querySelector<HTMLElement>('.reading-progress span');
    const sections = navigation.map(({ id }) => ({
      id,
      target: root.querySelector<HTMLElement>('#' + id),
    }));
    const media=window.matchMedia('(min-width: 900px) and (hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)');
    const connection=(navigator as Navigator & {connection?:{saveData?:boolean}}).connection;
    let pointerFrame=0,scrollFrame=0;
    let active:HTMLElement|null=null;
    let x=0,y=0;
    let previousSection:Section='top';
    const enabled=()=>media.matches&&!connection?.saveData&&!document.hidden;
    const clamp=(value:number,min:number,max:number)=>Math.max(min,Math.min(max,value));

    function clearTarget(){
      if(pointerFrame)cancelAnimationFrame(pointerFrame);
      pointerFrame=0;
      if(!active)return;
      active.removeAttribute('data-micro-active');
      for(const key of ['--micro-x','--micro-y','--micro-dx','--micro-dy'])active.style.removeProperty(key);
      active=null;
    }
    function applyPointer(){
      pointerFrame=0;
      if(!active||!enabled()){clearTarget();return;}
      const rect=active.getBoundingClientRect();
      if(!rect.width||!rect.height||rect.bottom<=0||rect.top>=innerHeight){clearTarget();return;}
      const px=clamp((x-rect.left)/rect.width,0,1);
      const py=clamp((y-rect.top)/rect.height,0,1);
      active.style.setProperty('--micro-x',(px*100).toFixed(1)+'%');
      active.style.setProperty('--micro-y',(py*100).toFixed(1)+'%');
      active.style.setProperty('--micro-dx',((px-.5)*7).toFixed(2)+'px');
      active.style.setProperty('--micro-dy',((py-.5)*5).toFixed(2)+'px');
      active.dataset.microActive='true';
    }
    function move(event:PointerEvent){
      if(!enabled()||event.pointerType!=='mouse'){clearTarget();return;}
      const next=event.target instanceof Element?event.target.closest<HTMLElement>(targetSelector):null;
      if(next!==active){clearTarget();active=next&&root!.contains(next)?next:null;}
      if(!active)return;
      x=event.clientX;y=event.clientY;
      if(!pointerFrame)pointerFrame=requestAnimationFrame(applyPointer);
    }
    function leave(event:PointerEvent){
      if(active&&!(event.relatedTarget instanceof Node&&active.contains(event.relatedTarget)))clearTarget();
    }
    function updateScroll(){
      scrollFrame=0;
      const max=document.documentElement.scrollHeight-innerHeight;
      const value=max>0?clamp(window.scrollY/max,0,1):0;
      if(progress){
        progress.style.transform='scaleX('+value.toFixed(4)+')';
        progress.dataset.progress=value.toFixed(4);
      }
      // Even in landscape, allow for the sticky header and anchor padding.
      const threshold = clamp(innerHeight * .32, 96, 220);
      let next: Section = 'top';
      for (const { id, target } of sections) {
        if (target && target.getBoundingClientRect().top <= threshold) next = id;
      }
      if(next!==previousSection){previousSection=next;setActiveSection(next);}
    }
    function scheduleScroll(){
      // Clear hover state on scrolling; the pointer may no longer cover its target.
      clearTarget();
      if(!scrollFrame)scrollFrame=requestAnimationFrame(updateScroll);
    }
    const resizeObserver=new ResizeObserver(scheduleScroll);
    resizeObserver.observe(root);
    root.addEventListener('pointermove',move,{passive:true});
    root.addEventListener('pointerout',leave);
    root.addEventListener('pointercancel',clearTarget);
    window.addEventListener('scroll',scheduleScroll,{passive:true});
    window.addEventListener('resize',scheduleScroll,{passive:true});
    media.addEventListener('change',clearTarget);
    document.addEventListener('visibilitychange',clearTarget);
    updateScroll();
    return()=>{
      resizeObserver.disconnect();clearTarget();
      if(scrollFrame)cancelAnimationFrame(scrollFrame);
      root.removeEventListener('pointermove',move);root.removeEventListener('pointerout',leave);root.removeEventListener('pointercancel',clearTarget);
      window.removeEventListener('scroll',scheduleScroll);window.removeEventListener('resize',scheduleScroll);
      media.removeEventListener('change',clearTarget);document.removeEventListener('visibilitychange',clearTarget);
    };
  },[ref]);
  return activeSection;
}
