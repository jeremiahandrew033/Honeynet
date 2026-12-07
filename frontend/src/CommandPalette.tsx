import { useEffect,useRef,useState } from 'react';
import { Search, X, ChevronRight, Maximize2, RefreshCw } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

type Item={id:string;label:string;icon:LucideIcon};
export function CommandPalette({items,activeTab,onClose,onNavigate,onFullscreen,onSync}:{items:Item[];activeTab:string;onClose:()=>void;onNavigate:(id:string)=>void;onFullscreen:()=>void;onSync:()=>void}){
  const dialog=useRef<HTMLDialogElement>(null);
  const input=useRef<HTMLInputElement>(null);
  const [search,setSearch]=useState('');
  useEffect(()=>{
    const el=dialog.current;if(!el)return;
    const previous=document.activeElement as HTMLElement|null;
    el.showModal();input.current?.focus();
    return()=>{if(el.open)el.close();if(previous?.isConnected)previous.focus();};
  },[]);
  const filtered=items.filter(item=>(item.label+' '+item.id).toLowerCase().includes(search.toLowerCase()));
  return <dialog ref={dialog} className="cmd-modal accessible-command" aria-label="Workspace commands" onCancel={e=>{e.preventDefault();onClose();}} onClick={e=>{if(e.target===e.currentTarget){const r=e.currentTarget.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)onClose();}}}>
    <div className="cmd-heading"><Search size={18} aria-hidden="true"/><strong>Workspace commands</strong><button type="button" className="viewer-button" aria-label="Close workspace commands" onClick={onClose}><X size={16}/></button></div>
    <input ref={input} type="search" className="cmd-search-input" aria-label="Search workspace commands" placeholder="Find a module…" value={search} onChange={e=>setSearch(e.target.value)}/>
    <div className="cmd-list">
      {filtered.map(({id,label,icon:Icon})=><button type="button" key={id} className={'cmd-item '+(id===activeTab?'selected':'')} onClick={()=>{onNavigate(id);onClose();}}><Icon size={15} aria-hidden="true"/><span>{label}</span><ChevronRight size={13} aria-hidden="true"/></button>)}
      {!filtered.length&&<p className="cmd-no-results">No matching modules.</p>}
      <button type="button" className="cmd-item" onClick={()=>{onFullscreen();onClose();}}><Maximize2 size={15} aria-hidden="true"/><span>Toggle Fullscreen Command Center</span></button>
      <button type="button" className="cmd-item" onClick={()=>{onSync();onClose();}}><RefreshCw size={15} aria-hidden="true"/><span>Force Telemetry Resync</span></button>
    </div>
  </dialog>;
}
