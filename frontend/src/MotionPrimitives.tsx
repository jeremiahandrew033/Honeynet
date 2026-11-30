import React, { useEffect, useState, useRef } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { motionTokens, itemFadeUp, pageVariants } from './motion';

// Animated KPI Counter for numbers
export const AnimatedCounter: React.FC<{ value: number; duration?: number; suffix?: string; prefix?: string }> = ({
  value,
  duration = 0.8,
  suffix = '',
  prefix = '',
}) => {
  const [displayValue, setDisplayValue] = useState(0);
  const displayValRef = useRef(displayValue);

  useEffect(() => {
    let startTime: number | null = null;
    const startVal = displayValRef.current;
    const targetVal = value;

    if (startVal === targetVal) return;

    let animFrame: number;
    const step = (timestamp: number) => {
      if (!startTime) startTime = timestamp;
      const progress = Math.min((timestamp - startTime) / (duration * 1000), 1);
      // ease-out cubic
      const easeProgress = 1 - Math.pow(1 - progress, 3);
      const current = Math.floor(startVal + (targetVal - startVal) * easeProgress);
      displayValRef.current = current;
      setDisplayValue(current);

      if (progress < 1) {
        animFrame = requestAnimationFrame(step);
      } else {
        displayValRef.current = targetVal;
        setDisplayValue(targetVal);
      }
    };

    animFrame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(animFrame);
  }, [value, duration]);

  return <span>{prefix}{displayValue.toLocaleString()}{suffix}</span>;
};

// Animated Card wrapper with hover elevation
export const MotionCard: React.FC<{ children: React.ReactNode; className?: string; style?: React.CSSProperties }> = ({
  children,
  className = 'soc-card',
  style,
}) => {
  return (
    <motion.div
      variants={itemFadeUp}
      whileHover={{
        y: -2,
        borderColor: 'rgba(14, 165, 233, 0.4)',
        boxShadow: '0 8px 24px rgba(0, 0, 0, 0.5), 0 0 12px rgba(14, 165, 233, 0.15)',
        transition: { duration: motionTokens.duration.hover, ease: motionTokens.ease.standard },
      }}
      className={className}
      style={style}
    >
      {children}
    </motion.div>
  );
};

// Page Transition wrapper
export const MotionPage: React.FC<{ pageKey: string; children: React.ReactNode }> = ({
  pageKey,
  children,
}) => {
  return (
    <AnimatePresence mode="wait">
      <motion.div
        key={pageKey}
        variants={pageVariants}
        initial="initial"
        animate="animate"
        exit="exit"
        className="soc-page-wrapper"
        style={{ width: '100%' }}
      >
        {children}
      </motion.div>
    </AnimatePresence>
  );
};

// Pulsing Indicator for active live status / threats
export const PulsingBadge: React.FC<{ color?: string; label?: string; size?: number }> = ({
  color = '#10b981',
  label,
  size = 7,
}) => {
  return (
    <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
      <span style={{ position: 'relative', display: 'flex', width: size, height: size }}>
        <motion.span
          animate={{ scale: [1, 2.2, 1], opacity: [0.8, 0, 0.8] }}
          transition={{ duration: 1.8, repeat: Infinity, ease: 'easeInOut' }}
          style={{
            position: 'absolute',
            width: '100%',
            height: '100%',
            borderRadius: '50%',
            backgroundColor: color,
            opacity: 0.75,
          }}
        />
        <span
          style={{
            position: 'relative',
            display: 'inline-block',
            width: size,
            height: size,
            borderRadius: '50%',
            backgroundColor: color,
          }}
        />
      </span>
      {label && <span>{label}</span>}
    </div>
  );
};
