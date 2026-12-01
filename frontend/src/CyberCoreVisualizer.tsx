import React, { useEffect, useRef, useState } from 'react';
import { ZoomIn, ZoomOut, RotateCcw, Maximize2, Minimize2, Crosshair } from 'lucide-react';
import { useReducedMotion } from 'motion/react';
import type { SessionRecord, LiveEvent } from './types';

interface CyberCoreProps {
  sessions: SessionRecord[];
  events: LiveEvent[];
  selectedSessionId?: string | null;
  onSelectSession?: (sessionId: string) => void;
  systemOnline?: boolean;
  isExpanded?: boolean;
  onToggleExpand?: () => void;
  minHeight?: number;
}

interface HoveredNode {
  session: SessionRecord;
  x: number;
  y: number;
  maxWidth: number;
}

export const CyberCoreVisualizer: React.FC<CyberCoreProps> = ({
  sessions,
  events,
  selectedSessionId = null,
  onSelectSession,
  systemOnline = true,
  isExpanded = false,
  onToggleExpand,
  minHeight = 360,
}) => {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const prefersReduced = useReducedMotion();
  const telemetryRef = useRef({ sessions, events, selectedSessionId, onSelectSession, systemOnline });
  const redrawRef = useRef<(() => void) | null>(null);

  // Refresh the data without restarting the visualization or its animation clock.
  useEffect(() => {
    telemetryRef.current = { sessions, events, selectedSessionId, onSelectSession, systemOnline };
    redrawRef.current?.();
  }, [sessions, events, selectedSessionId, onSelectSession, systemOnline]);

  const [zoom, setZoom] = useState<number>(1);
  const [hoveredNode, setHoveredNode] = useState<HoveredNode | null>(null);
  const transformRef = useRef({ zoom: 1, targetZoom: 1, panX: 0, panY: 0, targetPanX: 0, targetPanY: 0 });
  const dragRef = useRef({ dragging: false, moved: false, startX: 0, startY: 0, basePanX: 0, basePanY: 0 });

  // Sync external zoom state to smooth interpolation target
  const applyZoomDelta = (delta: number) => {
    const next = Math.min(2.4, Math.max(0.65, Number((transformRef.current.targetZoom + delta).toFixed(2))));
    transformRef.current.targetZoom = next;
    setZoom(next);
    redrawRef.current?.();
  };

  const resetView = () => {
    transformRef.current.targetZoom = 1;
    transformRef.current.targetPanX = 0;
    transformRef.current.targetPanY = 0;
    setZoom(1);
    redrawRef.current?.();
  };

  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId = 0;
    let isVisible = true;
    let width = container.clientWidth || 720;
    let height = container.clientHeight || minHeight;

    // Render sharply on high-DPI displays, with a bounded pixel cost.
    const resizeCanvas = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.max(1, Math.round(width * dpr));
      canvas.height = Math.max(1, Math.round(height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resizeCanvas();

    const resizeObserver = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 0 && entry.contentRect.height > 0) {
          width = Math.floor(entry.contentRect.width);
          height = Math.floor(entry.contentRect.height);
          resizeCanvas();
          redrawRef.current?.();
        }
      }
    });
    resizeObserver.observe(container);

    const visObserver = new IntersectionObserver(
      ([entry]) => {
        isVisible = entry.isIntersecting;
      },
      { threshold: 0.05 }
    );
    visObserver.observe(container);

    const mouse = { rawX: -1000, rawY: -1000 };
    let coreAngle = 0;
    let ringOuterAngle = 0;
    let ringMidAngle = 0;
    let radarAngle = 0;

    // Cache derived geometry inputs until the telemetry arrays change.
    let previousSessions: SessionRecord[] | null = null;
    let previousEvents: LiveEvent[] | null = null;
    let visibleSessions: SessionRecord[] = [];
    let uniqueSensors: string[] = [];

    const syncTelemetry = () => {
      const { sessions: currentSessions, events: currentEvents } = telemetryRef.current;
      if (currentSessions === previousSessions && currentEvents === previousEvents) return;
      previousSessions = currentSessions;
      previousEvents = currentEvents;
      visibleSessions = currentSessions.slice(0, 16);
      uniqueSensors = Array.from(new Set([
        ...currentSessions.map((s) => s.sensor).filter(Boolean),
        ...currentEvents.map((e) => e.sensor).filter(Boolean),
      ]));
    };

    const packets: Array<{
      sessionId: string;
      progress: number;
      speed: number;
      incoming: boolean;
      color: string;
    }> = [];

    const getNodePositions = (w: number, h: number) => {
      syncTelemetry();
      const tr = transformRef.current;
      const cx = w / 2 + tr.panX;
      const cy = h / 2 + tr.panY;
      const maxR = Math.min(w, h) * 0.41 * tr.zoom;
      const sessionR = maxR * 0.86;
      const sensorR = maxR * 0.54;

      const sessionNodes = visibleSessions.map((s, i) => {
        const angle = (i / Math.max(visibleSessions.length, 1)) * Math.PI * 2 - Math.PI / 2;
        return {
          session: s,
          angle,
          nx: cx + Math.cos(angle) * sessionR,
          ny: cy + Math.sin(angle) * sessionR,
        };
      });

      const sensorNodes = uniqueSensors.map((sensor, i) => {
        const angle = (i / Math.max(uniqueSensors.length, 1)) * Math.PI * 2;
        return {
          sensor,
          angle,
          sx: cx + Math.cos(angle) * sensorR,
          sy: cy + Math.sin(angle) * sensorR,
        };
      });

      return { cx, cy, maxR, sessionNodes, sensorNodes };
    };

    const handleWheel = (e: WheelEvent) => {
      e.preventDefault();
      const delta = e.deltaY < 0 ? 0.14 : -0.14;
      const next = Math.min(2.4, Math.max(0.65, Number((transformRef.current.targetZoom + delta).toFixed(2))));
      transformRef.current.targetZoom = next;
      setZoom(next);
      redrawRef.current?.();
    };

    const handleMouseDown = (e: MouseEvent) => {
      if (e.button !== 0) return;
      const rect = canvas.getBoundingClientRect();
      mouse.rawX = e.clientX - rect.left;
      mouse.rawY = e.clientY - rect.top;
      dragRef.current = {
        dragging: true,
        moved: false,
        startX: e.clientX,
        startY: e.clientY,
        basePanX: transformRef.current.targetPanX,
        basePanY: transformRef.current.targetPanY,
      };
    };

    const handleMouseMove = (e: MouseEvent) => {
      const rect = canvas.getBoundingClientRect();
      mouse.rawX = e.clientX - rect.left;
      mouse.rawY = e.clientY - rect.top;

      if (dragRef.current.dragging) {
        const dx = e.clientX - dragRef.current.startX;
        const dy = e.clientY - dragRef.current.startY;
        if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
          dragRef.current.moved = true;
        }
        transformRef.current.targetPanX = dragRef.current.basePanX + dx;
        transformRef.current.targetPanY = dragRef.current.basePanY + dy;
      }

      if (dragRef.current.dragging) redrawRef.current?.();
      if (!dragRef.current.dragging && (mouse.rawX < 0 || mouse.rawY < 0 || mouse.rawX > width || mouse.rawY > height)) return;

      // Hit test hovered session node
      const { sessionNodes } = getNodePositions(width, height);
      let found: HoveredNode | null = null;
      for (const item of sessionNodes) {
        const dist = Math.hypot(mouse.rawX - item.nx, mouse.rawY - item.ny);
        if (dist < 18) {
          found = { session: item.session, x: item.nx, y: item.ny, maxWidth: width };
          break;
        }
      }
      canvas.style.cursor = found ? 'pointer' : dragRef.current.dragging ? 'grabbing' : 'grab';
      setHoveredNode(found);
    };

    const handleMouseUp = () => {
      if (!dragRef.current.moved && dragRef.current.dragging) {
        const { sessionNodes } = getNodePositions(width, height);
        for (const item of sessionNodes) {
          const dist = Math.hypot(mouse.rawX - item.nx, mouse.rawY - item.ny);
          if (dist < 20) {
            telemetryRef.current.onSelectSession?.(item.session.session_id);
            break;
          }
        }
      }
      dragRef.current.dragging = false;
    };

    const handleMouseLeave = () => {
      dragRef.current.dragging = false;
      setHoveredNode(null);
    };

    canvas.addEventListener('wheel', handleWheel, { passive: false });
    canvas.addEventListener('mousedown', handleMouseDown);
    window.addEventListener('mousemove', handleMouseMove);
    window.addEventListener('mouseup', handleMouseUp);
    canvas.addEventListener('mouseleave', handleMouseLeave);

    const drawFrame = (dt: number) => {
      // Time-based interpolation keeps the same motion on 60/120/144Hz displays.
      const { systemOnline, selectedSessionId } = telemetryRef.current;
      const tr = transformRef.current;
      const damping = prefersReduced ? 1 : 1 - Math.exp(-10.5 * dt);
      tr.zoom += (tr.targetZoom - tr.zoom) * damping;
      tr.panX += (tr.targetPanX - tr.panX) * damping;
      tr.panY += (tr.targetPanY - tr.panY) * damping;

      coreAngle = (coreAngle + 0.36 * dt) % (Math.PI * 2);
      ringOuterAngle = (ringOuterAngle + 0.15 * dt) % (Math.PI * 2);
      ringMidAngle = (ringMidAngle - 0.228 * dt) % (Math.PI * 2);
      radarAngle = (radarAngle + 1.08 * dt) % (Math.PI * 2);

      ctx.clearRect(0, 0, width, height);

      const { cx, cy, maxR, sessionNodes, sensorNodes } = getNodePositions(width, height);

      // Soft luminous core and layered orbital reticles (decorative only).
      const aura = ctx.createRadialGradient(cx, cy, 0, cx, cy, maxR);
      aura.addColorStop(0, 'rgba(0, 217, 255, 0.13)');
      aura.addColorStop(0.45, 'rgba(0, 217, 255, 0.045)');
      aura.addColorStop(1, 'rgba(0, 217, 255, 0)');
      ctx.fillStyle = aura;
      ctx.fillRect(0, 0, width, height);
      ctx.lineWidth = 2;
      for (let i = 0; i < 4; i++) {
        const start = ringOuterAngle + i * Math.PI / 2;
        ctx.beginPath();
        ctx.arc(cx, cy, maxR * 0.94, start, start + Math.PI * 0.17);
        ctx.strokeStyle = 'rgba(0, 217, 255, 0.42)';
        ctx.stroke();
      }

      // Subtle tactical crosshair grid lines centered on core
      ctx.strokeStyle = 'rgba(0, 217, 255, 0.08)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, cy);
      ctx.lineTo(width, cy);
      ctx.moveTo(cx, 0);
      ctx.lineTo(cx, height);
      ctx.stroke();

      // 1. Outermost Azimuth Compass Ring (Decorative Telemetry Frame)
      ctx.beginPath();
      ctx.arc(cx, cy, maxR, 0, Math.PI * 2);
      ctx.strokeStyle = 'rgba(0, 217, 255, 0.24)';
      ctx.lineWidth = 1;
      ctx.stroke();

      for (let i = 0; i < 72; i++) {
        const a = (i / 72) * Math.PI * 2 + ringOuterAngle;
        const isMajor = i % 6 === 0;
        const tickLen = isMajor ? 10 : i % 2 === 0 ? 5 : 2.5;
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(a) * maxR, cy + Math.sin(a) * maxR);
        ctx.lineTo(cx + Math.cos(a) * (maxR - tickLen), cy + Math.sin(a) * (maxR - tickLen));
        ctx.strokeStyle = isMajor ? 'rgba(0, 217, 255, 0.7)' : 'rgba(0, 217, 255, 0.22)';
        ctx.lineWidth = isMajor ? 1.5 : 1;
        ctx.stroke();
      }

      // 2. Mid Counter-Rotating Dashed Ring
      ctx.beginPath();
      ctx.arc(cx, cy, maxR * 0.86, 0, Math.PI * 2);
      ctx.setLineDash([3, 7]);
      ctx.strokeStyle = 'rgba(0, 217, 255, 0.16)';
      ctx.stroke();
      ctx.setLineDash([]);

      // 3. Inner Segmented Operational Rings (3 independent arcs)
      const innerR = maxR * 0.54;
      ctx.beginPath();
      ctx.arc(cx, cy, innerR, ringMidAngle, ringMidAngle + Math.PI * 0.85);
      ctx.strokeStyle = 'rgba(0, 217, 255, 0.45)';
      ctx.lineWidth = 1.8;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx, cy, innerR, ringMidAngle + Math.PI, ringMidAngle + Math.PI * 1.75);
      ctx.strokeStyle = systemOnline ? 'rgba(0, 255, 156, 0.5)' : 'rgba(255, 49, 88, 0.5)';
      ctx.lineWidth = 1.8;
      ctx.stroke();

      // 4. Radar Sweep Cone
      ctx.save();
      const sweepGrad = ctx.createRadialGradient(cx, cy, 0, cx, cy, maxR);
      sweepGrad.addColorStop(0, 'rgba(0, 217, 255, 0.16)');
      sweepGrad.addColorStop(1, 'rgba(0, 217, 255, 0)');
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, maxR, radarAngle, radarAngle + 0.55);
      ctx.closePath();
      ctx.fillStyle = sweepGrad;
      ctx.fill();

      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(radarAngle + 0.55) * maxR, cy + Math.sin(radarAngle + 0.55) * maxR);
      ctx.strokeStyle = 'rgba(0, 217, 255, 0.7)';
      ctx.lineWidth = 1.4;
      ctx.stroke();
      ctx.restore();

      // 5. Central Hexagonal Honeynet Core
      const hexR = Math.max(28, 36 * tr.zoom);
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(coreAngle);

      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const a = (i / 6) * Math.PI * 2;
        const hx = Math.cos(a) * hexR;
        const hy = Math.sin(a) * hexR;
        if (i === 0) ctx.moveTo(hx, hy);
        else ctx.lineTo(hx, hy);
      }
      ctx.closePath();
      ctx.fillStyle = 'rgba(0, 217, 255, 0.11)';
      ctx.fill();
      ctx.strokeStyle = '#00D9FF';
      ctx.lineWidth = 2;
      ctx.shadowColor = '#00D9FF';
      ctx.shadowBlur = 12;
      ctx.stroke();
      ctx.shadowBlur = 0;

      // Counter-rotated inner honeycomb core
      ctx.rotate(-coreAngle * 2);
      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const a = (i / 6) * Math.PI * 2 + Math.PI / 6;
        const hx = Math.cos(a) * (hexR * 0.58);
        const hy = Math.sin(a) * (hexR * 0.58);
        if (i === 0) ctx.moveTo(hx, hy);
        else ctx.lineTo(hx, hy);
      }
      ctx.closePath();
      ctx.strokeStyle = systemOnline ? '#00FF9C' : '#FF3158';
      ctx.lineWidth = 1.3;
      ctx.stroke();
      ctx.restore();

      // Core Status Labels
      ctx.fillStyle = '#FFFFFF';
      ctx.font = '700 10px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('HONEYNET', cx, cy - 5);
      ctx.font = '700 8px "JetBrains Mono", monospace';
      ctx.fillStyle = systemOnline ? '#00FF9C' : '#FF3158';
      ctx.fillText(systemOnline ? 'CORE: ONLINE' : 'CORE: DEGRADED', cx, cy + 7);

      // 6. Real Observed Sensor Relays (Inner Ring)
      sensorNodes.forEach(({ sensor, sx, sy }) => {
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(sx, sy);
        ctx.strokeStyle = 'rgba(0, 255, 156, 0.25)';
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.fillStyle = '#03070B';
        ctx.strokeStyle = '#00FF9C';
        ctx.lineWidth = 1.6;
        ctx.fillRect(sx - 6, sy - 6, 12, 12);
        ctx.strokeRect(sx - 6, sy - 6, 12, 12);

        ctx.font = '700 8.5px "JetBrains Mono", monospace';
        ctx.fillStyle = '#00FF9C';
        ctx.textAlign = 'center';
        ctx.fillText(`SENSOR:${sensor.toUpperCase()}`, sx, sy + 15);
      });

      // 7. Real Observed Session / Attacker Nodes (Outer Ring)
      sessionNodes.forEach(({ session, angle, nx, ny }) => {
        const isMal = session.predicted_label === 'MALICIOUS';
        const isSusp = session.predicted_label === 'SUSPICIOUS';
        const isBenign = session.predicted_label === 'BENIGN';
        const nodeColor = isMal ? '#FF3158' : isSusp ? '#FFB020' : isBenign ? '#00FF9C' : '#00D9FF';
        const isSelected = selectedSessionId === session.session_id;

        // Vector connection line to core (or closest sensor)
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(angle) * (hexR + 4), cy + Math.sin(angle) * (hexR + 4));
        ctx.lineTo(nx, ny);
        ctx.strokeStyle = isMal
          ? 'rgba(255, 49, 88, 0.35)'
          : isSusp
            ? 'rgba(255, 176, 32, 0.28)'
            : 'rgba(0, 217, 255, 0.2)';
        ctx.lineWidth = isSelected ? 2 : 1;
        ctx.stroke();

        // Selection target bracket
        if (isSelected) {
          ctx.strokeStyle = '#00D9FF';
          ctx.lineWidth = 1.6;
          ctx.strokeRect(nx - 14, ny - 14, 28, 28);
        }

        // Outer ring halo
        ctx.beginPath();
        ctx.arc(nx, ny, 10, 0, Math.PI * 2);
        ctx.strokeStyle = nodeColor;
        ctx.lineWidth = 1;
        ctx.stroke();

        // Core node dot
        ctx.beginPath();
        ctx.arc(nx, ny, 5.5, 0, Math.PI * 2);
        ctx.fillStyle = nodeColor;
        ctx.shadowColor = nodeColor;
        ctx.shadowBlur = 8;
        ctx.fill();
        ctx.shadowBlur = 0;

        // Node technical label
        ctx.font = '600 9px "JetBrains Mono", monospace';
        ctx.fillStyle = '#E6F4FA';
        ctx.textAlign = 'center';
        ctx.fillText(session.source_ip, nx, ny + 18);

        // Decorative flow markers represent recorded session relationships, not live packets.
        if (dt > 0 && Math.random() < 1 - Math.exp(-0.72 * dt) && packets.length < 32) {
          packets.push({
            sessionId: session.session_id,
            progress: 0,
            speed: 0.84 + Math.min(1.08, (session.commands_count || 1) * 0.12),
            incoming: true,
            color: nodeColor,
          });
        }
      });

      // 8. Moving Data Packets along observed vectors
      for (let p = packets.length - 1; p >= 0; p--) {
        const pkt = packets[p];
        const target = sessionNodes.find(({ session }) => session.session_id === pkt.sessionId);
        if (!target) {
          packets.splice(p, 1);
          continue;
        }
        pkt.progress += pkt.speed * dt;
        if (pkt.progress >= 1) {
          packets.splice(p, 1);
          continue;
        }
        const sx = cx + Math.cos(target.angle) * (hexR + 4);
        const sy = cy + Math.sin(target.angle) * (hexR + 4);
        const t = pkt.incoming ? 1 - pkt.progress : pkt.progress;
        const px = sx + (target.nx - sx) * t;
        const py = sy + (target.ny - sy) * t;

        const tailT = Math.min(1, Math.max(0, t + (pkt.incoming ? 0.12 : -0.12)));
        const tailX = sx + (target.nx - sx) * tailT;
        const tailY = sy + (target.ny - sy) * tailT;
        if (Math.hypot(px - tailX, py - tailY) > 0.1) {
          const trail = ctx.createLinearGradient(tailX, tailY, px, py);
          trail.addColorStop(0, 'transparent');
          trail.addColorStop(1, pkt.color);
          ctx.beginPath();
          ctx.moveTo(tailX, tailY);
          ctx.lineTo(px, py);
          ctx.strokeStyle = trail;
          ctx.lineWidth = 2;
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(px, py, 2.5, 0, Math.PI * 2);
        ctx.fillStyle = pkt.color;
        ctx.shadowColor = pkt.color;
        ctx.shadowBlur = 7;
        ctx.fill();
        ctx.shadowBlur = 0;
      }
    };

    redrawRef.current = prefersReduced ? () => drawFrame(0) : null;
    if (prefersReduced) {
      drawFrame(0);
    } else {
      let lastTime: number | null = null;
      const loop = (time: number) => {
        if (isVisible && document.visibilityState === 'visible') {
          const dt = lastTime === null ? 1 / 60 : Math.min((time - lastTime) / 1000, 0.05);
          lastTime = time;
          drawFrame(dt);
        } else {
          lastTime = null;
        }
        animId = requestAnimationFrame(loop);
      };
      animId = requestAnimationFrame(loop);
    }

    return () => {
      redrawRef.current = null;
      resizeObserver.disconnect();
      visObserver.disconnect();
      canvas.removeEventListener('wheel', handleWheel);
      canvas.removeEventListener('mousedown', handleMouseDown);
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
      canvas.removeEventListener('mouseleave', handleMouseLeave);
      if (animId) cancelAnimationFrame(animId);
    };
  }, [prefersReduced, minHeight]);

  return (
    <div
      ref={containerRef}
      style={{
        position: 'relative',
        width: '100%',
        height: '100%',
        minHeight: `${minHeight}px`,
        backgroundColor: '#03070B',
        backgroundImage:
          'radial-gradient(circle at 50% 50%, rgba(0, 217, 255, 0.08) 0%, transparent 65%), linear-gradient(rgba(0, 217, 255, 0.03) 1px, transparent 1px), linear-gradient(90deg, rgba(0, 217, 255, 0.03) 1px, transparent 1px)',
        backgroundSize: '100% 100%, 28px 28px, 28px 28px',
        border: '1px solid rgba(0, 217, 255, 0.28)',
        borderRadius: '2px',
        overflow: 'hidden',
        boxShadow: 'inset 0 0 40px rgba(0, 0, 0, 0.9), 0 8px 32px rgba(0, 0, 0, 0.7)',
      }}
    >
      {/* Technical Corner Brackets */}
      <span className="hud-corner-bracket hud-top-left" />
      <span className="hud-corner-bracket hud-top-right" />
      <span className="hud-corner-bracket hud-bottom-left" />
      <span className="hud-corner-bracket hud-bottom-right" />

      {/* Top HUD Overlay Bar */}
      <div
        className="mono"
        style={{
          position: 'absolute',
          top: 8,
          left: 12,
          right: 12,
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          fontSize: '10px',
          zIndex: 10,
          pointerEvents: 'none',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: '#00D9FF' }}>
          <Crosshair size={12} />
          <span style={{ fontWeight: 700, letterSpacing: '0.08em' }}>BLACKGRID // TOPOLOGY CORE MATRIX</span>
          <span className={`soc-tag ${systemOnline ? 'soc-tag-success' : 'soc-tag-danger'}`}>
            {systemOnline ? 'TELEMETRY LINKED' : 'LINK DEGRADED'}
          </span>
        </div>

        {/* Interactive Zoom & Expand Controls */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '4px', pointerEvents: 'auto' }}>
          <span style={{ color: '#8CA6B8', marginRight: '6px' }}>{Math.round(zoom * 100)}%</span>
          <button
            type="button"
            onClick={() => applyZoomDelta(0.2)}
            className="soc-toggle-btn"
            title="Zoom In"
            aria-label="Zoom in topology"
          >
            <ZoomIn size={13} />
          </button>
          <button
            type="button"
            onClick={() => applyZoomDelta(-0.2)}
            className="soc-toggle-btn"
            title="Zoom Out"
            aria-label="Zoom out topology"
          >
            <ZoomOut size={13} />
          </button>
          <button
            type="button"
            onClick={resetView}
            className="soc-toggle-btn"
            title="Reset Pan & Zoom"
            aria-label="Reset topology view"
          >
            <RotateCcw size={13} />
          </button>
          {onToggleExpand && (
            <button
              type="button"
              onClick={onToggleExpand}
              className="soc-toggle-btn"
              title={isExpanded ? 'Restore Layout' : 'Expand Visualization'}
              aria-label={isExpanded ? 'Restore visualization' : 'Expand visualization'}
            >
              {isExpanded ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
            </button>
          )}
        </div>
      </div>

      {/* Animated SVG HUD Corner Reticles (non-interactive overlay) */}
      <svg
        width="100%"
        height="100%"
        style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 2, opacity: 0.45 }}
      >
        <line x1="12" y1="36" x2="120" y2="36" stroke="#00D9FF" strokeWidth="1" strokeDasharray="3 3" />
        <line x1="12" y1="36" x2="12" y2="90" stroke="#00D9FF" strokeWidth="1" />
      </svg>

      {/* Interactive Canvas Layer */}
      <canvas ref={canvasRef} style={{ width: '100%', height: '100%', display: 'block', position: 'relative', zIndex: 4 }} />

      {/* Node Hover Tooltip */}
      {hoveredNode && (
        <div
          className="mono"
          style={{
            position: 'absolute',
            left: Math.min(hoveredNode.x + 16, hoveredNode.maxWidth - 210),
            top: Math.max(40, hoveredNode.y - 30),
            background: 'rgba(3, 7, 11, 0.95)',
            border: '1px solid #00D9FF',
            padding: '7px 10px',
            borderRadius: '2px',
            fontSize: '10px',
            color: '#E6F4FA',
            zIndex: 20,
            pointerEvents: 'none',
            boxShadow: '0 8px 24px rgba(0, 0, 0, 0.85)',
            minWidth: '185px',
          }}
        >
          <div style={{ color: '#00D9FF', fontWeight: 700, marginBottom: '3px' }}>
            NODE // {hoveredNode.session.source_ip}
          </div>
          <div>STATUS: {hoveredNode.session.status.toUpperCase()}</div>
          <div>CLASS: {hoveredNode.session.predicted_label || 'UNCLASSIFIED'}</div>
          <div>CMDS: {hoveredNode.session.commands_count} • LOGINS: {hoveredNode.session.login_attempts}</div>
          <div style={{ color: '#00FF9C', marginTop: '3px' }}>[CLICK TO INSPECT SESSION]</div>
        </div>
      )}

      {/* Bottom Legend: Clearly Separating Illustrative Rings vs Observed Telemetry */}
      <div
        className="mono"
        style={{
          position: 'absolute',
          bottom: 8,
          left: 12,
          right: 12,
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          fontSize: '9.5px',
          color: '#8CA6B8',
          zIndex: 10,
          pointerEvents: 'none',
          flexWrap: 'wrap',
          gap: '8px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
            <span style={{ width: 7, height: 7, border: '1px solid #00FF9C', display: 'inline-block' }} />
            OBSERVED SENSOR
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
            <span style={{ width: 7, height: 7, borderRadius: '50%', background: '#FF3158', display: 'inline-block' }} />
            MALICIOUS
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
            <span style={{ width: 7, height: 7, borderRadius: '50%', background: '#FFB020', display: 'inline-block' }} />
            SUSPICIOUS
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
            <span style={{ width: 7, height: 7, borderRadius: '50%', background: '#00FF9C', display: 'inline-block' }} />
            BENIGN
          </span>
        </div>
        <span style={{ color: '#526B7D' }}>
          RINGS/FLOW MARKERS: ILLUSTRATIVE • NODES: OBSERVED TELEMETRY • DRAG/SCROLL TO PAN/ZOOM
        </span>
      </div>
    </div>
  );
};
