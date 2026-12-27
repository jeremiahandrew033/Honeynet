import { useEffect, useState } from 'react';
import type { RefObject } from 'react';

export const navigation = [
  { id: 'platform', label: 'Platform' },
  { id: 'how-it-works', label: 'How it works' },
  { id: 'intelligence', label: 'Intelligence' },
  { id: 'architecture', label: 'Architecture' },
] as const;

export type Section = 'top' | (typeof navigation)[number]['id'] | 'demo';

export function useSiteMicroInteractions(ref: RefObject<HTMLDivElement | null>) {
  const [activeSection, setActiveSection] = useState<Section>('top');
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const root = ref.current;
    if (!root) return;

    const progressEl = root.querySelector<HTMLElement>('.hn-reading-progress span');
    const trackedIds: Section[] = ['platform', 'how-it-works', 'demo', 'intelligence', 'architecture'];
    const sections = trackedIds.map((id) => ({
      id,
      target: root.querySelector<HTMLElement>('#' + id),
    }));

    const finePointer = window.matchMedia('(hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)');
    let raf = 0;
    let magRaf = 0;
    let activeMag: HTMLElement | null = null;
    let ptrX = 0;
    let ptrY = 0;
    let prevSection: Section = 'top';
    let prevScrolled = false;

    const clearMag = () => {
      if (magRaf) cancelAnimationFrame(magRaf);
      magRaf = 0;
      if (!activeMag) return;
      activeMag.style.removeProperty('--hn-mag-x');
      activeMag.style.removeProperty('--hn-mag-y');
      activeMag = null;
    };

    const applyMag = () => {
      magRaf = 0;
      if (!activeMag || !finePointer.matches || document.hidden) {
        clearMag();
        return;
      }
      const rect = activeMag.getBoundingClientRect();
      if (!rect.width || !rect.height) {
        clearMag();
        return;
      }
      const nx = Math.max(-1, Math.min(1, ((ptrX - rect.left) / rect.width - 0.5) * 2));
      const ny = Math.max(-1, Math.min(1, ((ptrY - rect.top) / rect.height - 0.5) * 2));
      // Maximum displacement capped at 3px
      activeMag.style.setProperty('--hn-mag-x', (nx * 3).toFixed(2) + 'px');
      activeMag.style.setProperty('--hn-mag-y', (ny * 3).toFixed(2) + 'px');
    };

    const onPointerMove = (e: PointerEvent) => {
      if (!finePointer.matches || e.pointerType !== 'mouse') {
        clearMag();
        return;
      }
      const target = e.target instanceof Element ? e.target.closest<HTMLElement>('.hn-magnetic') : null;
      if (target !== activeMag) {
        clearMag();
        activeMag = target && root.contains(target) ? target : null;
      }
      if (!activeMag) return;
      ptrX = e.clientX;
      ptrY = e.clientY;
      if (!magRaf) magRaf = requestAnimationFrame(applyMag);
    };

    const onPointerOut = (e: PointerEvent) => {
      if (activeMag && !(e.relatedTarget instanceof Node && activeMag.contains(e.relatedTarget))) {
        clearMag();
      }
    };

    const update = () => {
      raf = 0;
      const max = document.documentElement.scrollHeight - window.innerHeight;
      const ratio = max > 0 ? Math.max(0, Math.min(1, window.scrollY / max)) : 0;
      if (progressEl) {
        progressEl.style.transform = `scaleX(${ratio.toFixed(4)})`;
      }
      const nextScrolled = window.scrollY > 24;
      if (nextScrolled !== prevScrolled) {
        prevScrolled = nextScrolled;
        setScrolled(nextScrolled);
      }

      const threshold = Math.max(96, Math.min(220, window.innerHeight * 0.3));
      let next: Section = 'top';
      for (const { id, target } of sections) {
        if (target && target.getBoundingClientRect().top <= threshold) {
          next = id;
        }
      }
      if (next !== prevSection) {
        prevSection = next;
        setActiveSection(next);
      }
    };

    const schedule = () => {
      clearMag();
      if (!raf) raf = requestAnimationFrame(update);
    };

    root.addEventListener('pointermove', onPointerMove, { passive: true });
    root.addEventListener('pointerout', onPointerOut);
    root.addEventListener('pointercancel', clearMag);
    window.addEventListener('scroll', schedule, { passive: true });
    window.addEventListener('resize', schedule, { passive: true });
    document.addEventListener('visibilitychange', clearMag);
    update();

    return () => {
      clearMag();
      if (raf) cancelAnimationFrame(raf);
      root.removeEventListener('pointermove', onPointerMove);
      root.removeEventListener('pointerout', onPointerOut);
      root.removeEventListener('pointercancel', clearMag);
      window.removeEventListener('scroll', schedule);
      window.removeEventListener('resize', schedule);
      document.removeEventListener('visibilitychange', clearMag);
    };
  }, [ref]);

  return { activeSection, scrolled };
}
