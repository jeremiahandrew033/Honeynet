import { useEffect, useRef, useState } from 'react';
import { FileClock, Pause, Play, RotateCcw, Terminal } from 'lucide-react';

// Everything in the illustration is local. The paths represent one sample session.
const lid = 'M-127 -6 L-11 -66 Q0 -72 11 -66 L127 -6 Q139 0 127 6 L11 66 Q0 72 -11 66 L-127 6 Q-139 0 -127 -6 Z';
const edge = 'M-133 0 Q-133 3 -127 6 L-11 66 Q0 72 11 66 L127 6 Q133 3 133 0';
const inbound = 'M80 136 V175 Q80 183 88 187 L185 237';
const outbound = 'M408 274 L512 328 Q520 332 520 340 V354';

function ServerLayer({ y, top = false }: { y: number; top?: boolean }) {
  return (
    <g transform={`translate(300 ${y})`}>
      <path d={lid} transform="translate(0 30) scale(.91)" fill="#07352d" stroke="#24d996" strokeWidth="2" />
      <path d={edge} transform="translate(0 30) scale(.91)" stroke="#52ffc0" strokeWidth="3" filter="url(#hn-light)" />
      <path d={edge + ' V22 Q133 25 127 28 L11 88 Q0 94 -11 88 L-127 28 Q-133 25 -133 22 Z'}
        fill="url(#hn-side)" stroke="#44796e" />
      <path d={lid} fill="url(#hn-lid)" stroke="#8ce2c1" strokeWidth="1.4" />
      <path d={edge} transform="translate(0 3)" stroke="#5be6a9" opacity=".45" />
      <g transform="translate(-119 17) skewY(27.35)">
        {Array.from({ length: 16 }, (_, i) => (
          <rect key={i} x={i * 4.4} width="2" height="10" rx="1" fill="#020d10" stroke="#386054" strokeWidth=".5" />
        ))}
        <path d="M80 5l20 .01" stroke="#56ffbf" strokeWidth="3" strokeLinecap="round" filter="url(#hn-light)" />
      </g>
      <g transform="translate(18 70) skewY(-27.35)">
        {[0, 10, 20].map(x => <circle key={x} cx={x} cy="2" r="2.5" fill="#84ffda" filter="url(#hn-light)" />)}
        <rect x="42" y="-3" width="55" height="10" rx="2" stroke="#346055" fill="#041214" />
        <path d="M49 2h40" stroke="#4abfa0" strokeDasharray="2 3" strokeWidth="4" />
      </g>
      {top && <>
        <path d={lid} transform="scale(.91)" stroke="#96ffdb" strokeOpacity=".35" />
        <path d={lid} transform="scale(.73)" stroke="#a8ffe2" strokeOpacity=".4" strokeDasharray="1 5" />
        <g transform="matrix(2.15 0 -.4 1.28 -42 -31)" stroke="#bcffe7" strokeWidth="2"
          strokeLinejoin="round" className="session-mark">
          <path d="M9 29 16 25V38L9 42Z M20 19 27 15V32L20 36Z M31 10 38 6V26L31 30Z" fill="#39c997" />
          <circle cx="42" cy="7" r="1.5" fill="#edfffa" />
        </g>
      </>}
    </g>
  );
}

function SessionDiagram() {
  return (
    <svg className="network-svg" viewBox="0 0 600 470" fill="none" role="img"
      aria-label="Sample session. A honeypot records an SSH login and its commands for review.">
      <defs>
        <linearGradient id="hn-side">
          <stop stopColor="#1b5144"/><stop offset=".05" stopColor="#10312b"/>
          <stop offset=".46" stopColor="#092023"/><stop offset=".5" stopColor="#235244"/>
          <stop offset=".55" stopColor="#061518"/><stop offset=".94" stopColor="#0c2426"/>
          <stop offset="1" stopColor="#245747"/>
        </linearGradient>
        <linearGradient id="hn-lid" x2=".7" y2="1">
          <stop stopColor="#489880"/><stop offset=".35" stopColor="#205247"/>
          <stop offset=".77" stopColor="#0e302d"/><stop offset="1" stopColor="#245e4c"/>
        </linearGradient>
        <radialGradient id="hn-halo">
          <stop stopColor="#08e697" stopOpacity=".34"/><stop offset="1" stopColor="#08e697" stopOpacity="0"/>
        </radialGradient>
        <pattern id="hn-grid" width="64" height="33" patternUnits="userSpaceOnUse">
          <path d="M0 0L64 33 M0 33L64 0" stroke="#6fcba9" strokeOpacity=".15"/>
          <circle cx="32" cy="16.5" r="1.4" fill="#78e4ba" fillOpacity=".4"/>
        </pattern>
        <filter id="hn-light" x="-100%" y="-100%" width="300%" height="300%" colorInterpolationFilters="sRGB">
          <feGaussianBlur stdDeviation="3" result="glow"/>
          <feMerge><feMergeNode in="glow"/><feMergeNode in="glow"/><feMergeNode in="SourceGraphic"/></feMerge>
        </filter>
      </defs>
      <rect className="session-grid" width="600" height="470" fill="url(#hn-grid)" />
      <ellipse cx="300" cy="245" rx="265" ry="225" fill="url(#hn-halo)" />
      <g className="network-mesh">
        <g stroke="#69dbb3" strokeOpacity=".26">
          <ellipse cx="300" cy="270" rx="242" ry="126" strokeDasharray="2 7" />
          <ellipse cx="300" cy="270" rx="219" ry="113" />
          <path d="M300 45V436 M144 110v150 M456 174v153" strokeDasharray="4 6" />
          <path d="M294 45h12 M294 436h12 M138 110h12 M450 174h12" />
        </g>
        <g strokeWidth="2">
          <path d={inbound} stroke="#f6b471" strokeOpacity=".65"/>
          <path d={outbound} stroke="#62e8bc" strokeOpacity=".65"/>
          <path className="session-in" d={inbound} pathLength="100" stroke="#ffca84" />
          <path className="session-out" d={outbound} pathLength="100" stroke="#86ffdb" />
        </g>
        <g transform="translate(300 310)" stroke="#55d79f">
          <path d={lid} transform="scale(1.28)" strokeDasharray="4 6" opacity=".42"/>
          <path d={lid} transform="scale(1.16)" fill="#061817" fillOpacity=".66" opacity=".8"/>
          <path d={lid} transform="scale(1.07)" fill="url(#hn-halo)"/>
        </g>
        <ServerLayer y={262} />
        <ServerLayer y={217} />
        <ServerLayer y={172} top />
        <g className="session-scan" transform="translate(300 172)">
          <path d={lid} transform="scale(1.07)" fill="#38ffad" fillOpacity=".12" stroke="#a4ffda"
            strokeWidth="2" filter="url(#hn-light)" />
        </g>
        <g className="session-labels" textAnchor="middle">
          <g transform="translate(80 108)" color="#ffc58c">
            <circle className="session-source" r="34" stroke="currentColor"/>
            <circle r="28" stroke="currentColor" fill="#211b17"/>
            <Terminal x="-14" y="-14" width="28" height="28" />
            <text y="-49" fill="currentColor">SSH login</text>
          </g>
          <path d="M394 142l46 -46h61" stroke="#8dc6b6"/>
          <circle cx="394" cy="142" r="3.5" fill="#d2ffef" />
          <text x="480" y="81" fill="#cef5e8">Honeypot</text>
          <g transform="translate(520 382)" color="#93ffce">
            <circle className="session-target" r="34" stroke="currentColor"/>
            <circle r="28" stroke="currentColor" fill="#0b2c24"/>
            <FileClock x="-13" y="-13" width="26" height="26" />
            <text y="61" fill="currentColor">Session</text>
          </g>
        </g>
      </g>
    </svg>
  );
}

type Playback = 'static' | 'ready' | 'running' | 'paused' | 'complete';
const actions = { ready: 'Play', running: 'Pause', paused: 'Resume', complete: 'Replay' };

export function NetworkScene() {
  const root = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<Playback>('static');
  const active = state === 'running' || state === 'paused';

  useEffect(() => {
    const scene = root.current!;
    const desktop = matchMedia('(min-width: 900px) and (hover: hover) and (pointer: fine)');
    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    const connection = (navigator as Navigator & { connection?: EventTarget & { saveData?: boolean } }).connection;
    let visible = false;
    let started = false;
    function update() {
      if (reduced.matches || connection?.saveData) {
        setState('static');
      } else if (!visible || document.hidden) {
        setState(current => current === 'running' ? 'complete' : current);
      } else if (!started && desktop.matches) {
        started = true;
        setState('running');
      } else {
        setState(current => current === 'static' ? 'ready' : current);
      }
    }
    const observer = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      update();
    });
    observer.observe(scene);
    reduced.addEventListener('change', update);
    connection?.addEventListener('change', update);
    document.addEventListener('visibilitychange', update);
    return () => {
      observer.disconnect();
      reduced.removeEventListener('change', update);
      connection?.removeEventListener('change', update);
      document.removeEventListener('visibilitychange', update);
    };
  }, []);

  useEffect(() => {
    if (state !== 'running') return;
    const scene = root.current!;
    const hero = scene.closest<HTMLElement>('.hero')!;
    const svg = scene.querySelector('svg')!;
    const mesh = svg.querySelector('.network-mesh')!;
    function reset() {
      scene.dataset.pointer = 'idle';
      mesh.removeAttribute('transform');
    }
    function move(event: PointerEvent) {
      if (event.pointerType === 'touch') return;
      const rect = svg.getBoundingClientRect();
      const x = (event.clientX - rect.left) / rect.width - .5;
      const y = (event.clientY - rect.top) / rect.height - .5;
      if (Math.abs(x) > .5 || Math.abs(y) > .5) return reset();
      scene.dataset.pointer = 'active';
      mesh.setAttribute('transform', `translate(${x * 14} ${y * 10})`);
    }
    hero.addEventListener('pointermove', move);
    hero.addEventListener('pointerleave', reset);
    return () => {
      hero.removeEventListener('pointermove', move);
      hero.removeEventListener('pointerleave', reset);
      reset();
    };
  }, [state]);

  const Icon = state === 'running' ? Pause : state === 'complete' ? RotateCcw : Play;
  return (
    <div className="network-scene" ref={root} data-playback={state} data-pointer="idle"
      data-motion={state === 'running' ? 'running' : state === 'complete' ? 'idle' : 'static'}>
      <SessionDiagram />
      <div className="session-caption">
        {state !== 'static' && (
          <button type="button" className="network-motion-control" aria-label={actions[state] + ' sample session'}
            onClick={() => setState(state === 'running' ? 'paused' : 'running')}>
            <Icon size={16} aria-hidden="true" />
          </button>
        )}
        <div aria-hidden="true">
          <span className="session-example">Sample session</span>
          {active ? (
            <div className="session-steps" onAnimationEnd={() => setState('complete')}>
              <span>SSH login received</span>
              <span>Command logged · whoami</span>
              <span>Session ready for review</span>
            </div>
          ) : <span>{state === 'complete' ? 'Session ready for review' : 'SSH login and command log'}</span>}
        </div>
      </div>
    </div>
  );
}
