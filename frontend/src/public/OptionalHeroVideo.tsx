import {useEffect,useRef,useState} from 'react';
import {siteConfig} from './siteConfig';

type Connection=EventTarget & {saveData?:boolean;effectiveType?:string};

export function OptionalHeroVideo(){
  const [video,setVideo]=useState(false);
  const [playing,setPlaying]=useState(false);
  const [visible,setVisible]=useState(false);
  const [userPaused,setUserPaused]=useState(false);
  const marker=useRef<HTMLSpanElement>(null);
  const videoRef=useRef<HTMLVideoElement>(null);
  useEffect(()=>{
    const hero=marker.current?.closest('.hero');
    if(!hero)return;
    const media=window.matchMedia('(min-width: 900px) and (prefers-reduced-motion: no-preference)');
    const connection=(navigator as Navigator & {connection?:Connection}).connection;
    let controller:AbortController|undefined;
    let intersecting=false;
    let eligibleBefore=false;
    let checked=false;
    let disposed=false;
    const eligible=()=>media.matches&&!connection?.saveData&&!['slow-2g','2g'].includes(connection?.effectiveType??'');
    const update=()=>{
      if(disposed)return;
      const canUse=eligible();
      const active=canUse&&intersecting&&!document.hidden;
      setVisible(active);
      if(!canUse){
        controller?.abort();controller=undefined;checked=false;
        setVideo(false);setPlaying(false);
      }
      if(canUse&&!eligibleBefore)checked=false;
      eligibleBefore=canUse;
      if(!active||checked||controller)return;
      const request=new AbortController();controller=request;
      void fetch(siteConfig.heroVideo,{method:'HEAD',credentials:'omit',signal:request.signal}).then(response=>{
        if(disposed||request.signal.aborted||!eligible())return;
        checked=true;
        if(response.ok&&response.headers.get('content-type')?.startsWith('video/'))setVideo(true);
      }).catch(()=>{if(!request.signal.aborted)checked=true;}).finally(()=>{
        if(controller===request)controller=undefined;
      });
    };
    const observer=new IntersectionObserver(entries=>{
      intersecting=Boolean(entries[0]?.isIntersecting&&entries[0].intersectionRatio>=.2);
      update();
    },{threshold:[0,.2]});
    observer.observe(hero);
    media.addEventListener('change',update);
    connection?.addEventListener('change',update);
    document.addEventListener('visibilitychange',update);
    update();
    return()=>{
      disposed=true;controller?.abort();observer.disconnect();
      media.removeEventListener('change',update);
      connection?.removeEventListener('change',update);
      document.removeEventListener('visibilitychange',update);
    };
  },[]);
  useEffect(()=>{
    const element=videoRef.current;
    if(!element)return;
    if(!visible||userPaused||!video){element.pause();return;}
    let cancelled=false;
    void element.play().catch(()=>{if(!cancelled)setPlaying(false);});
    return()=>{cancelled=true;element.pause();};
  },[video,visible,userPaused]);
  return <>
    <span ref={marker} hidden aria-hidden="true"/>
    {video&&<div className="optional-hero-video" aria-hidden="true"><video ref={videoRef} src={siteConfig.heroVideo} poster={siteConfig.poster} muted loop playsInline preload="none" onPlay={()=>setPlaying(true)} onPause={()=>setPlaying(false)} onError={()=>{setPlaying(false);setVideo(false);}}/></div>}
    {video&&<button type="button" className="video-control button button-quiet" onClick={()=>{if(playing){setUserPaused(true);videoRef.current?.pause();}else{setUserPaused(false);if(visible)void videoRef.current?.play().catch(()=>setPlaying(false));}}}>{playing?'Pause background video':'Play background video'}</button>}
  </>;
}
