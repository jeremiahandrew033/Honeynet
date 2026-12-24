import type { LucideIcon } from 'lucide-react';
import { workspaceTime } from './sessionTelemetry';

interface Scope<T> {
  label: string;
  icon: LucideIcon;
  matches: (row: T) => boolean;
}

export function ScopeBar<T>({ scopes, rows, ready, active, onSelect }: {
  scopes: Scope<T>[];
  rows: T[];
  ready: boolean;
  active: number;
  onSelect: (index: number) => void;
}) {
  return (
    <div role="group" className="inv-scopes" aria-label="Quick filters">
      {scopes.map(({ label, icon: Icon, matches }, index) => (
        <button key={label} type="button" aria-pressed={active === index} onClick={() => onSelect(index)}>
          <Icon size={15} aria-hidden="true" />{label}
          <span>{ready ? rows.filter(matches).length : '—'}</span>
        </button>
      ))}
    </div>
  );
}

export function TableTime({ value }: { value: string }) {
  const stamp = workspaceTime(value);
  return stamp === '—' ? stamp : (
    <time className="inv-time mono" title={stamp}>
      {stamp.slice(11, 19)}<small>{stamp.slice(0, 10)}</small>
    </time>
  );
}
