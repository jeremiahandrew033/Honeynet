import {useEffect,useRef,useState} from 'react';
import {useReducedMotion} from 'motion/react';
import {siteConfig} from './siteConfig';

export function OptionalHeroVideo(){
  const reduced=useReducedMotion();
  const [video,setVideo]=useState(false);
  const [playing,setPlaying]=useState(false);
  const videoRef=useRef<HTMLVideoElement>(null);
  useEffect(()=>{
    if(reduced)return;
    const media=window.matchMedia('(min-width: 900px) and (prefers-reduced-motion: no-preference)');
    const connection=(navigator as Navigator & {connection?:{saveData?:boolean;effectiveType?:string}}).connection;
    let controller:AbortController|undefined;
    const check=()=>{
      controller?.abort();setVideo(false);setPlaying(false);
      if(!media.matches||connection?.saveData||['slow-2g','2g'].includes(connection?.effectiveType??''))return;
      const request=new AbortController();controller=request;
      void fetch(siteConfig.heroVideo,{method:'HEAD',credentials:'omit',signal:request.signal}).then(r=>{
        if(!request.signal.aborted&&media.matches&&r.ok&&r.headers.get('content-type')?.startsWith('video/'))setVideo(true);
      }).catch(()=>{});
    };
    check();media.addEventListener('change',check);
    return()=>{controller?.abort();media.removeEventListener('change',check)};
  },[reduced]);
  return <>
    {video&&!reduced&&<div className="optional-hero-video" aria-hidden="true"><video ref={videoRef} src={siteConfig.heroVideo} poster={siteConfig.poster} muted autoPlay loop playsInline preload="none" onPlay={()=>setPlaying(true)} onPause={()=>setPlaying(false)} onError={()=>setVideo(false)}/></div>}
    {video&&!reduced&&<button type="button" className="video-control button button-quiet" onClick={()=>{const element=videoRef.current;if(element){if(element.paused)void element.play().catch(()=>setVideo(false));else element.pause();}}}>{playing?'Pause background video':'Play background video'}</button>}
  </>;
}
