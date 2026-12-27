import React, { useEffect, useState, useRef } from 'react';
import { motion, useReducedMotion } from 'motion/react';
import { motionTokens, itemFadeUp, hudAssembleVariants } from './motion';

// Rolling digital counter for Blackgrid telemetry
export const AnimatedCounter: React.FC<{
  value: number;
  duration?: number;
  prefix?: string;
  suffix?: string;
}> = ({ value, duration = 0.75, prefix = '', suffix = '' }) => {
  const prefersReduced = useReducedMotion();
  const [displayValue, setDisplayValue] = useState(prefersReduced ? value : 0);
  const displayValRef = useRef(displayValue);

  useEffect(() => {
    if (prefersReduced) {
      displayValRef.current = value;
      return;
    }

    let startTime: number | null = null;
    const startVal = displayValRef.current;
    const targetVal = value;
    if (startVal === targetVal) return;

    let animFrame: number;
    const step = (timestamp: number) => {
      if (!startTime) startTime = timestamp;
      const progress = Math.min((timestamp - startTime) / (duration * 1000), 1);
      const easeProgress = 1 - Math.pow(1 - progress, 4);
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
  }, [value, duration, prefersReduced]);

  const shownValue = prefersReduced ? value : displayValue;

  return (
    <span className="mono">
      {prefix}
      {shownValue.toLocaleString()}
      {suffix}
    </span>
  );
};

// Isolated live UTC clock to prevent parent re-renders
export const UtcClock: React.FC = () => {
  const [now, setNow] = useState<string>(() => new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC');

  useEffect(() => {
    const id = setInterval(() => {
      setNow(new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC');
    }, 1000);
    return () => clearInterval(id);
  }, []);

  return (
    <span
      className="mono"
      style={{
        fontSize: '11px',
        color: 'var(--ds-text-secondary)',
        letterSpacing: '0.03em',
        padding: '0 9px',
        height: '32px',
        display: 'inline-flex',
        alignItems: 'center',
        border: '1px solid var(--ds-border)',
        background: 'var(--ds-surface)',
        borderRadius: 'var(--radius-md, 6px)',
      }}
    >
      {now}
    </span>
  );
};

// Custom Animated SVG Honeynet Hexagonal Identity Logo
export const HoneynetLogo: React.FC<{ size?: number; animated?: boolean }> = ({
  size = 30,
  animated = true,
}) => {
  const prefersReduced = useReducedMotion();
  const shouldAnimate = animated && !prefersReduced;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      style={{ flexShrink: 0 }}
    >
      {/* Rotating outer subtle technical ring */}
      <motion.circle
        cx="20"
        cy="20"
        r="18"
        stroke="#FFA000"
        strokeOpacity="0.32"
        strokeWidth="1"
        strokeDasharray="4 3"
        animate={shouldAnimate ? { rotate: 360 } : undefined}
        transition={shouldAnimate ? { repeat: Infinity, duration: 24, ease: 'linear' } : undefined}
        style={{ transformOrigin: '20px 20px' }}
      />
      {/* Outer hexagon */}
      <motion.polygon
        points="20,4 34,12 34,28 20,36 6,28 6,12"
        stroke="#F5F5F5"
        strokeOpacity="0.9"
        strokeWidth="1.6"
        fill="#121418"
        initial={shouldAnimate ? { pathLength: 0, opacity: 0.4 } : false}
        animate={{ pathLength: 1, opacity: 1 }}
        transition={{ duration: 0.7, ease: motionTokens.ease.standard }}
      />
      {/* Inner honeycomb core */}
      <motion.polygon
        points="20,10 28.5,15 28.5,25 20,30 11.5,25 11.5,15"
        stroke="#FFA000"
        strokeWidth="1.5"
        fill="rgba(255, 160, 0, 0.14)"
        animate={shouldAnimate ? { rotate: -360 } : undefined}
        transition={shouldAnimate ? { repeat: Infinity, duration: 36, ease: 'linear' } : undefined}
        style={{ transformOrigin: '20px 20px' }}
      />
      {/* Center reticle dot */}
      <circle cx="20" cy="20" r="2.3" fill="#FFA000" />
    </svg>
  );
};

// Angular HUD Panel with Technical Corner Brackets & Assembly Animation
export const HudPanel: React.FC<{
  children: React.ReactNode;
  title?: string;
  badge?: string;
  badgeTone?: 'primary' | 'success' | 'warning' | 'critical';
  icon?: React.ReactNode;
  rightSlot?: React.ReactNode;
  className?: string;
  style?: React.CSSProperties;
  bodyStyle?: React.CSSProperties;
}> = ({
  children,
  title,
  badge,
  badgeTone = 'primary',
  icon,
  rightSlot,
  className = '',
  style,
  bodyStyle,
}) => {
  const prefersReduced = useReducedMotion();
  const tagClass =
    badgeTone === 'success'
      ? 'soc-tag-success'
      : badgeTone === 'warning'
        ? 'soc-tag-warning'
        : badgeTone === 'critical'
          ? 'soc-tag-danger'
          : 'soc-tag-primary';

  return (
    <motion.section
      variants={prefersReduced ? undefined : hudAssembleVariants}
      initial={prefersReduced ? false : 'initial'}
      animate={prefersReduced ? false : 'animate'}
      className={`hud-panel ${className}`}
      style={style}
    >
      <span className="hud-corner-bracket hud-top-left" />
      <span className="hud-corner-bracket hud-top-right" />
      <span className="hud-corner-bracket hud-bottom-left" />
      <span className="hud-corner-bracket hud-bottom-right" />

      {title && (
        <div className="hud-panel-header">
          <div className="hud-panel-title">
            {icon}
            <span>{title}</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            {badge && <span className={`soc-tag ${tagClass}`}>{badge}</span>}
            {rightSlot}
          </div>
        </div>
      )}
      <div className="hud-panel-body" style={bodyStyle}>
        {children}
      </div>
    </motion.section>
  );
};

// Circular SVG ML Classification Gauge (Supervised Random Forest)
export const CircularMlGauge: React.FC<{
  benign: number;
  suspicious: number;
  malicious: number;
  unclassified: number;
}> = ({ benign, suspicious, malicious, unclassified }) => {
  const prefersReduced = useReducedMotion();
  const [hoveredKey, setHoveredKey] = React.useState<string | null>(null);
  const total = benign + suspicious + malicious + unclassified;
  const safeTotal = Math.max(total, 1);

  const radius = 44;
  const circumference = 2 * Math.PI * radius;

  const segments = [
    { key: 'MALICIOUS', count: malicious, color: '#EF4444' },
    { key: 'SUSPICIOUS', count: suspicious, color: '#F59E0B' },
    { key: 'BENIGN', count: benign, color: '#22C55E' },
    { key: 'UNCLASSIFIED', count: unclassified, color: '#7C8DA3' },
  ].filter((s) => s.count > 0);

  let cumulativeFraction = 0;

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: '16px', flexWrap: 'wrap' }}>
      <div style={{ position: 'relative', width: 116, height: 116, flexShrink: 0 }}>
        <svg width="116" height="116" viewBox="0 0 116 116" role="img" aria-label={`Session classifications: ${malicious} malicious, ${suspicious} suspicious, ${benign} benign, ${unclassified} unclassified`}>
          <circle
            cx="58"
            cy="58"
            r={radius}
            fill="none"
            stroke="rgba(148, 163, 184, 0.12)"
            strokeWidth="10"
          />
          {segments.map((seg) => {
            const frac = seg.count / safeTotal;
            const gap = segments.length > 1 ? 2 : 0;
            const dashLength = Math.max(0, frac * circumference - gap);
            const dashOffset = -cumulativeFraction * circumference;
            cumulativeFraction += frac;
            const dimmed = hoveredKey !== null && hoveredKey !== seg.key;

            return (
              <motion.circle
                key={seg.key}
                cx="58"
                cy="58"
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth="10"
                strokeDasharray={`${dashLength} ${circumference}`}
                strokeDashoffset={dashOffset}
                transform="rotate(-90 58 58)"
                style={{ opacity: dimmed ? 0.35 : 1, transition: 'opacity 150ms ease', cursor: 'pointer' }}
                onMouseEnter={() => setHoveredKey(seg.key)}
                onMouseLeave={() => setHoveredKey(null)}
                initial={prefersReduced ? false : { strokeDasharray: `0 ${circumference}` }}
                animate={{ strokeDasharray: `${dashLength} ${circumference}` }}
                transition={{ duration: prefersReduced ? 0 : 0.24, ease: motionTokens.ease.standard }}
              />
            );
          })}
        </svg>
        <div
          style={{
            position: 'absolute',
            inset: 0,
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
            pointerEvents: 'none',
          }}
        >
          <span className="mono" style={{ fontSize: '20px', fontWeight: 600, color: 'var(--ds-text-primary, #F1F5F9)', lineHeight: 1 }}>
            {total}
          </span>
          <span style={{ fontSize: '11px', color: 'var(--ds-text-muted, #7C8DA3)', marginTop: '3px' }}>
            Sessions
          </span>
        </div>
      </div>

      {/* Breakdown Legend */}
      <div style={{ flex: 1, minWidth: '170px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
        {[
          { label: 'MALICIOUS', title: 'Malicious', count: malicious, color: '#EF4444' },
          { label: 'SUSPICIOUS', title: 'Suspicious', count: suspicious, color: '#F59E0B' },
          { label: 'BENIGN', title: 'Benign', count: benign, color: '#22C55E' },
          { label: 'UNCLASSIFIED', title: 'Unclassified', count: unclassified, color: '#7C8DA3' },
        ].map((item) => {
          const isHighlighted = hoveredKey === item.label;
          return (
            <div
              key={item.label}
              onMouseEnter={() => setHoveredKey(item.label)}
              onMouseLeave={() => setHoveredKey(null)}
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '4px 6px',
                borderRadius: '4px',
                background: isHighlighted ? 'var(--ds-surface-hover, #1C2430)' : 'transparent',
                transition: 'background-color 150ms ease',
                cursor: 'default',
              }}
            >
              <span style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--ds-text-primary, #F1F5F9)', fontSize: '12.5px', fontWeight: 500 }}>
                <span style={{ width: 8, height: 8, borderRadius: 2, background: item.color, display: 'inline-block' }} />
                {item.title}
              </span>
              <span className="mono" style={{ fontSize: '12.5px', color: 'var(--ds-text-secondary, #94A3B8)' }}>
                <strong style={{ color: 'var(--ds-text-primary, #F1F5F9)', fontWeight: 600 }}>{item.count}</strong>
                {total > 0 ? ` (${((item.count / total) * 100).toFixed(0)}%)` : ''}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

// Mouse-responsive Spotlight Card for secondary views
export const SpotlightCard: React.FC<{
  children: React.ReactNode;
  className?: string;
  style?: React.CSSProperties;
  onClick?: () => void;
  spotlightColor?: string;
}> = ({
  children,
  className = 'soc-card',
  style,
  onClick,
  spotlightColor = 'rgba(0, 217, 255, 0.10)',
}) => {
  const cardRef = useRef<HTMLDivElement>(null);
  const glowRef = useRef<HTMLDivElement>(null);

  const handleMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    if (!cardRef.current) return;
    const rect = cardRef.current.getBoundingClientRect();
    if (glowRef.current) glowRef.current.style.background = `radial-gradient(360px circle at ${e.clientX - rect.left}px ${e.clientY - rect.top}px, ${spotlightColor}, transparent 75%)`;
  };

  return (
    <motion.div
      ref={cardRef}
      variants={itemFadeUp}
      onMouseMove={handleMouseMove}
      onMouseEnter={() => { if (glowRef.current) glowRef.current.style.opacity = '1'; }}
      onMouseLeave={() => { if (glowRef.current) glowRef.current.style.opacity = '0'; }}
      onClick={onClick}
      className={className}
      style={{
        position: 'relative',
        overflow: 'hidden',
        cursor: onClick ? 'pointer' : 'default',
        ...style,
      }}
    >
      <div ref={glowRef}
        style={{
          position: 'absolute',
          inset: 0,
          pointerEvents: 'none',
          opacity: 0,
          transition: 'opacity 0.2s ease',
          background: 'transparent',
          zIndex: 1,
        }}
      />
      <div style={{ position: 'relative', zIndex: 2 }}>{children}</div>
    </motion.div>
  );
};

// Honeycomb Canvas Background (offscreen-paused & reduced-motion aware)
export const HoneycombCanvas: React.FC<{ interactive?: boolean }> = ({ interactive = true }) => {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const prefersReduced = useReducedMotion();

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId: number = 0;
    let isVisible = true;
    let width = (canvas.width = canvas.parentElement?.clientWidth || window.innerWidth);
    let height = (canvas.height = canvas.parentElement?.clientHeight || window.innerHeight);

    const handleResize = () => {
      if (!canvas) return;
      width = canvas.width = canvas.parentElement?.clientWidth || window.innerWidth;
      height = canvas.height = canvas.parentElement?.clientHeight || window.innerHeight;
    };
    window.addEventListener('resize', handleResize);

    const observer = new IntersectionObserver(
      ([entry]) => {
        isVisible = entry.isIntersecting;
      },
      { threshold: 0.05 }
    );
    observer.observe(canvas);

    const mouse = { x: -1000, y: -1000, radius: 150 };
    const handleMouseMove = (e: MouseEvent) => {
      if (!interactive) return;
      const rect = canvas.getBoundingClientRect();
      mouse.x = e.clientX - rect.left;
      mouse.y = e.clientY - rect.top;
    };
    window.addEventListener('mousemove', handleMouseMove);

    const nodeCount = Math.min(48, Math.floor((width * height) / 14000));
    const nodes = Array.from({ length: nodeCount }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.4,
      vy: (Math.random() - 0.5) * 0.4,
      radius: Math.random() * 1.8 + 1.2,
      pulse: Math.random() * Math.PI,
      pulseSpeed: 0.02 + Math.random() * 0.02,
    }));

    const packets: Array<{ fromIdx: number; toIdx: number; progress: number; speed: number }> = [];

    const drawFrame = (staticOnly: boolean) => {
      ctx.clearRect(0, 0, width, height);

      const hexRadius = 38;
      const hexWidth = hexRadius * Math.sqrt(3);
      const hexHeight = hexRadius * 1.5;
      ctx.strokeStyle = 'rgba(0, 217, 255, 0.035)';
      ctx.lineWidth = 1;

      for (let y = 0; y < height + hexRadius; y += hexHeight) {
        const row = Math.floor(y / hexHeight);
        const offsetX = (row % 2) * (hexWidth / 2);
        for (let x = -hexWidth; x < width + hexWidth; x += hexWidth) {
          ctx.beginPath();
          for (let side = 0; side < 6; side++) {
            const angle = (Math.PI / 3) * side - Math.PI / 6;
            const hx = x + offsetX + hexRadius * Math.cos(angle);
            const hy = y + hexRadius * Math.sin(angle);
            if (side === 0) ctx.moveTo(hx, hy);
            else ctx.lineTo(hx, hy);
          }
          ctx.closePath();
          ctx.stroke();
        }
      }

      nodes.forEach((node, i) => {
        if (!staticOnly) {
          node.x += node.vx;
          node.y += node.vy;
          node.pulse += node.pulseSpeed;
          if (node.x < 0 || node.x > width) node.vx *= -1;
          if (node.y < 0 || node.y > height) node.vy *= -1;

          const dx = mouse.x - node.x;
          const dy = mouse.y - node.y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < mouse.radius && dist > 0) {
            const force = (mouse.radius - dist) / mouse.radius;
            node.x -= (dx / dist) * force * 2.5;
            node.y -= (dy / dist) * force * 2.5;
          }
        }

        const glow = Math.sin(node.pulse) * 0.4 + 0.6;
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(0, 217, 255, ${0.42 * glow})`;
        ctx.fill();

        for (let j = i + 1; j < nodes.length; j++) {
          const other = nodes[j];
          const ndx = other.x - node.x;
          const ndy = other.y - node.y;
          const nDist = Math.sqrt(ndx * ndx + ndy * ndy);
          if (nDist < 115) {
            ctx.beginPath();
            ctx.moveTo(node.x, node.y);
            ctx.lineTo(other.x, other.y);
            ctx.strokeStyle = `rgba(0, 217, 255, ${(1 - nDist / 115) * 0.16})`;
            ctx.lineWidth = 1;
            ctx.stroke();

            if (!staticOnly && Math.random() < 0.0007 && packets.length < 20) {
              packets.push({ fromIdx: i, toIdx: j, progress: 0, speed: 0.014 });
            }
          }
        }
      });

      for (let p = packets.length - 1; p >= 0; p--) {
        const pkt = packets[p];
        const from = nodes[pkt.fromIdx];
        const to = nodes[pkt.toIdx];
        if (!from || !to) {
          packets.splice(p, 1);
          continue;
        }
        pkt.progress += pkt.speed;
        if (pkt.progress >= 1) {
          packets.splice(p, 1);
          continue;
        }
        const px = from.x + (to.x - from.x) * pkt.progress;
        const py = from.y + (to.y - from.y) * pkt.progress;
        ctx.beginPath();
        ctx.arc(px, py, 2.2, 0, Math.PI * 2);
        ctx.fillStyle = '#00FF9C';
        ctx.fill();
      }
    };

    if (prefersReduced) {
      drawFrame(true);
    } else {
      const loop = () => {
        if (isVisible && document.visibilityState === 'visible') {
          drawFrame(false);
        }
        animId = requestAnimationFrame(loop);
      };
      animId = requestAnimationFrame(loop);
    }

    return () => {
      window.removeEventListener('resize', handleResize);
      window.removeEventListener('mousemove', handleMouseMove);
      observer.disconnect();
      if (animId) cancelAnimationFrame(animId);
    };
  }, [interactive, prefersReduced]);

  return (
    <canvas
      ref={canvasRef}
      style={{
        position: 'absolute',
        inset: 0,
        pointerEvents: 'none',
        zIndex: 1,
      }}
    />
  );
};

export const PulsingBadge: React.FC<{ color?: string; label?: string; size?: number }> = ({
  color = '#00FF9C',
  label,
  size = 7,
}) => {
  const prefersReduced = useReducedMotion();
  return (
    <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
      <span style={{ position: 'relative', display: 'flex', width: size, height: size }}>
        {!prefersReduced && (
          <span
            style={{
              position: 'absolute',
              inset: 0,
              borderRadius: '50%',
              backgroundColor: color,
              opacity: 0.75,
              animation: 'ping 900ms ease-out 1 forwards',
            }}
          />
        )}
        <span
          style={{
            position: 'relative',
            borderRadius: '50%',
            width: size,
            height: size,
            backgroundColor: color,
          }}
        />
      </span>
      {label && <span style={{ fontSize: '10.5px', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>{label}</span>}
    </div>
  );
};

// Backwards-compatible alias if referenced
export const HudCard: React.FC<{
  children: React.ReactNode;
  className?: string;
  style?: React.CSSProperties;
  title?: string;
  badge?: string;
}> = ({ children, className = '', style, title, badge }) => (
  <HudPanel title={title} badge={badge} className={className} style={style}>
    {children}
  </HudPanel>
);

export const RadarScanner: React.FC<{ activeBlips?: number; label?: string }> = ({
  activeBlips = 0,
  label = 'ACTIVE SENSORS',
}) => (
  <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
    <div className="hud-radar-sweep">
      <div style={{ position: 'absolute', width: '42px', height: '42px', borderRadius: '50%', border: '1px dashed rgba(0, 217, 255, 0.25)' }} />
      <div style={{ position: 'absolute', width: '20px', height: '20px', borderRadius: '50%', border: '1px solid rgba(0, 217, 255, 0.35)' }} />
      <div style={{ position: 'absolute', width: '100%', height: '1px', background: 'rgba(0, 217, 255, 0.2)' }} />
      <div style={{ position: 'absolute', height: '100%', width: '1px', background: 'rgba(0, 217, 255, 0.2)' }} />
      <div style={{ width: '4px', height: '4px', borderRadius: '50%', background: '#00D9FF' }} />
    </div>
    <div className="mono" style={{ display: 'flex', flexDirection: 'column', gap: '2px' }}>
      <span style={{ fontSize: '10px', fontWeight: 700, color: '#00D9FF' }}>TELEMETRY RADAR</span>
      <span style={{ fontSize: '9.5px', color: '#8CA6B8' }}>
        {label}: <strong style={{ color: '#00FF9C' }}>{activeBlips}</strong>
      </span>
    </div>
  </div>
);
