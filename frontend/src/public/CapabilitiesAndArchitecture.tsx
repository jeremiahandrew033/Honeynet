import React, { useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { ArrowRight } from 'lucide-react';
import { MOTION_EASING, MOTION_SPRING, MOTION_TIMING } from './motionTokens';
import { ARCHITECTURE_COMPONENTS, PLATFORM_CAPABILITIES } from './v4Data';

export const CapabilitiesSection: React.FC = () => {
  const reduced = useReducedMotion();
  const [selectedIdx, setSelectedIdx] = useState(0);
  const active = PLATFORM_CAPABILITIES[selectedIdx] ?? PLATFORM_CAPABILITIES[0];

  return (
    <div className="hn-cap-layout">
      <div className="hn-cap-list" role="tablist" aria-label="Platform capabilities">
        {PLATFORM_CAPABILITIES.map((cap, idx) => {
          const isSelected = idx === selectedIdx;
          return (
            <button
              key={cap.index}
              type="button"
              role="tab"
              aria-selected={isSelected}
              className={`hn-cap-item ${isSelected ? 'is-active' : ''}`}
              onClick={() => setSelectedIdx(idx)}
            >
              {isSelected && (
                <motion.span
                  layoutId="hn-cap-active"
                  className="hn-cap-active-bar"
                  transition={reduced ? { duration: 0 } : MOTION_SPRING}
                />
              )}
              <span className="hn-cap-idx hn-mono">{cap.index}</span>
              <span className="hn-cap-title">{cap.title}</span>
              <span className="hn-cap-sub">{cap.subtitle}</span>
            </button>
          );
        })}
      </div>

      <div className="hn-cap-preview" role="tabpanel" aria-label={active.title}>
        <AnimatePresence mode="wait" initial={false}>
          <motion.div
            key={active.index}
            initial={reduced ? false : { opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={reduced ? undefined : { opacity: 0 }}
            transition={{ duration: reduced ? 0 : MOTION_TIMING.tabMs / 1000, ease: MOTION_EASING.interaction }}
          >
            <div className="hn-cap-preview-head">
              <span className="hn-mono">{active.index} // {active.specLabel}</span>
              <span className="hn-mono hn-amber-val">{active.title.toUpperCase()}</span>
            </div>
            <h3>{active.subtitle}</h3>
            <p>{active.summary}</p>
            <div className="hn-cap-spec">
              <span className="hn-mono">{active.specValue}</span>
            </div>
            <svg viewBox="0 0 360 44" className="hn-cap-diagram" aria-hidden="true">
              <motion.line
                x1="18" y1="22" x2="342" y2="22"
                stroke="#292929"
                strokeWidth="1.5"
              />
              <motion.line
                x1="18" y1="22" x2="342" y2="22"
                stroke="#FF9D00"
                strokeWidth="1.5"
                initial={reduced ? false : { pathLength: 0 }}
                animate={{ pathLength: 1 }}
                transition={{ duration: reduced ? 0 : 0.45, ease: MOTION_EASING.entrance }}
              />
              {[18, 126, 234, 342].map((cx, i) => (
                <circle
                  key={cx}
                  cx={cx}
                  cy="22"
                  r={i === (selectedIdx % 4) ? 5 : 3.5}
                  fill={i === (selectedIdx % 4) ? '#FF9D00' : '#45D9E8'}
                />
              ))}
            </svg>
            <div className="hn-cap-terminal">
              {active.previewLines.map((line, i) => (
                <div key={i} className="hn-cap-line hn-mono">
                  <span className="hn-cap-ln">{String(i + 1).padStart(2, '0')}</span>
                  <span>{line}</span>
                </div>
              ))}
            </div>
          </motion.div>
        </AnimatePresence>
      </div>
    </div>
  );
};

export const ArchitectureDiagram: React.FC = () => {
  const [selectedNode, setSelectedNode] = useState<string>(ARCHITECTURE_COMPONENTS[0].name);
  const current = ARCHITECTURE_COMPONENTS.find((n) => n.name === selectedNode) ?? ARCHITECTURE_COMPONENTS[0];

  return (
    <div className="hn-arch-wrap">
      <div className="hn-arch-flow" role="group" aria-label="Honeynet system architecture flow">
        {ARCHITECTURE_COMPONENTS.map((node, idx) => {
          const active = node.name === selectedNode;
          return (
            <React.Fragment key={node.name}>
              <button
                type="button"
                className={`hn-arch-node ${active ? 'is-active' : ''}`}
                aria-pressed={active}
                onClick={() => setSelectedNode(node.name)}
              >
                <span className="hn-arch-role hn-mono">{node.role}</span>
                <strong>{node.name}</strong>
              </button>
              {idx < ARCHITECTURE_COMPONENTS.length - 1 && (
                <ArrowRight size={14} className="hn-arch-arrow" aria-hidden="true" />
              )}
            </React.Fragment>
          );
        })}
      </div>
      <div className="hn-arch-detail" aria-live="polite">
        <span className="hn-mono">{current.name.toUpperCase()} · {current.role.toUpperCase()}</span>
        <p>{current.detail}</p>
      </div>
    </div>
  );
};
