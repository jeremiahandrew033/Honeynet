import { useEffect, useRef, useState } from 'react';
import { Search, X, ChevronRight, Maximize2, RefreshCw } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

type Item = { id: string; label: string; icon: LucideIcon };

export function CommandPalette({
  items,
  activeTab,
  onClose,
  onNavigate,
  onFullscreen,
  onSync,
}: {
  items: Item[];
  activeTab: string;
  onClose: () => void;
  onNavigate: (id: string) => void;
  onFullscreen: () => void;
  onSync: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const [search, setSearch] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);

  useEffect(() => {
    const el = dialog.current;
    if (!el) return;
    const previous = document.activeElement as HTMLElement | null;
    el.showModal();
    input.current?.focus();
    return () => {
      if (el.open) el.close();
      if (previous?.isConnected) previous.focus();
    };
  }, []);

  const filtered = items.filter((item) =>
    (item.label + ' ' + item.id).toLowerCase().includes(search.toLowerCase())
  );

  const actions = [
    ...filtered.map((item) => ({
      key: item.id,
      label: item.label,
      icon: item.icon,
      isActive: item.id === activeTab,
      run: () => {
        onNavigate(item.id);
        onClose();
      },
    })),
    {
      key: '__fullscreen__',
      label: 'Toggle Fullscreen Command Center',
      icon: Maximize2,
      isActive: false,
      run: () => {
        onFullscreen();
        onClose();
      },
    },
    {
      key: '__sync__',
      label: 'Force Telemetry Resync',
      icon: RefreshCw,
      isActive: false,
      run: () => {
        onSync();
        onClose();
      },
    },
  ];

  const safeIndex = Math.min(selectedIndex, Math.max(actions.length - 1, 0));

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev + 1) % Math.max(actions.length, 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev - 1 + Math.max(actions.length, 1)) % Math.max(actions.length, 1));
    } else if (e.key === 'Enter' && actions[safeIndex]) {
      e.preventDefault();
      actions[safeIndex].run();
    }
  };

  return (
    <dialog
      ref={dialog}
      className="cmd-modal accessible-command"
      aria-label="Workspace commands"
      onKeyDown={handleKeyDown}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          const r = e.currentTarget.getBoundingClientRect();
          if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) {
            onClose();
          }
        }
      }}
    >
      <div className="cmd-heading">
        <Search size={16} aria-hidden="true" style={{ color: '#00D9FF' }} />
        <strong className="mono" style={{ fontSize: '11.5px', letterSpacing: '0.06em' }}>
          BLACKGRID // COMMAND PALETTE
        </strong>
        <button
          type="button"
          className="viewer-button"
          aria-label="Close workspace commands"
          onClick={onClose}
        >
          <X size={15} />
        </button>
      </div>
      <input
        ref={input}
        type="search"
        className="cmd-search-input"
        aria-label="Search workspace commands"
        placeholder="Jump to module or run action (↑↓ Enter)…"
        value={search}
        onChange={(e) => {
          setSearch(e.target.value);
          setSelectedIndex(0);
        }}
      />
      <div className="cmd-list">
        {!filtered.length && <p className="cmd-no-results">No matching modules.</p>}
        {actions.map(({ key, label, icon: Icon, isActive, run }, idx) => (
          <button
            type="button"
            key={key}
            className={`cmd-item ${idx === safeIndex || isActive ? 'selected' : ''}`}
            onMouseEnter={() => setSelectedIndex(idx)}
            onClick={run}
          >
            <Icon size={15} aria-hidden="true" style={{ color: idx === safeIndex ? '#00D9FF' : undefined }} />
            <span style={{ flex: 1, textAlign: 'left' }}>{label}</span>
            <ChevronRight size={13} aria-hidden="true" />
          </button>
        ))}
      </div>
    </dialog>
  );
}
