import { useLayoutEffect, useRef, type RefObject } from 'react';
import type { LiveEvent } from './types';

function canHighlight(node: HTMLElement) {
  return !document.hidden && !node.closest('[inert]') &&
    !window.matchMedia('(prefers-reduced-motion: reduce)').matches &&
    typeof node.animate === 'function' && node.getClientRects().length > 0;
}

// IDs increase at ingestion. Advance even during freezes so scrolling back,
// changing filters or returning to a hidden tab cannot replay old arrivals.
export function useArrivalHighlights(
  container: RefObject<HTMLElement | null>,
  events: readonly LiveEvent[],
  enabled: boolean,
  ready: boolean,
) {
  const lastId = useRef<number | null>(null);
  useLayoutEffect(() => {
    if (!ready) return;
    const previous = lastId.current;
    const newest = events.reduce((max, row) =>
      Number.isSafeInteger(row.id) ? Math.max(max, row.id) : max, previous ?? 0);
    lastId.current = newest;
    const root = container.current;
    if (previous === null || newest === previous || !enabled || !root || !canHighlight(root)) return;

    // Limit a burst to a few accents. Never change row positions or selection.
    const fresh = events.filter(row => row.id > previous && Number.isSafeInteger(row.id))
      .sort((a, b) => b.id - a.id).slice(0, 6);
    for (const row of fresh) {
      const el = root.querySelector<HTMLElement>(`[data-event-id="${row.id}"]`);
      if (!el || el.matches('.selected, .highlighted')) continue;
      el.animate([{ backgroundColor: 'rgb(56 189 248 / 16%)', offset: 0 }, {}],
        { duration: 750, easing: 'ease-out', id: 'telemetry-arrival' });
    }
  }, [container, events, enabled, ready]);
}

// Show the exact new reading immediately. Tint only real changes, never the
// first reading, a missing value, or an unchanged refresh.
export function useReadingHighlight(value: string | number | null | undefined) {
  const node = useRef<HTMLDivElement>(null);
  const previous = useRef(value);
  useLayoutEffect(() => {
    const old = previous.current;
    previous.current = value;
    if (old == null || value == null || old === value || !node.current || !canHighlight(node.current)) return;
    const animation = node.current.animate([{ color: 'var(--ds-info)', offset: 0 }, {}],
      { duration: 480, easing: 'ease-out', id: 'telemetry-reading' });
    return () => animation.cancel();
  }, [value]);
  return node;
}
