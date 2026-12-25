import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Bot,
  Maximize2,
  Minimize2,
  Plus,
  Send,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import {
  createCopilotConversation,
  deleteCopilotConversation,
  getCopilotConversation,
  listCopilotConversations,
  streamCopilotMessage,
} from './api';
import { CopyButton, SearchInput, SeverityBadge } from './TablePrimitives';
import { sanitizeTelemetryText } from './tableUtils';
import './HoneynetCopilot.css';

interface CopilotMsg {
  id?: number;
  role: 'user' | 'assistant';
  content: string;
  citations?: { sessions?: string[]; events?: number[] };
}

interface CopilotConv {
  id: string;
  title: string;
  updated_at: string;
}

interface HoneynetCopilotProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  context?: Record<string, unknown>;
  onSelectSession?: (sessionId: string) => void;
}

const SUGGESTIONS = [
  'What happened in the last 24 hours?',
  'Which sessions require investigation?',
  'Summarize recent security alerts.',
];

export const HoneynetCopilot: React.FC<HoneynetCopilotProps> = ({
  open,
  onOpenChange,
  context,
  onSelectSession,
}) => {
  const [fullscreen, setFullscreen] = useState(false);
  const [conversations, setConversations] = useState<CopilotConv[]>([]);
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [messages, setMessages] = useState<CopilotMsg[]>([]);
  const [search, setSearch] = useState('');
  const [input, setInput] = useState('');
  const [streaming, setStreaming] = useState(false);
  const [aiStatus, setAiStatus] = useState<string>('ready');
  const abortRef = useRef<AbortController | null>(null);

  const refreshList = useCallback(async (q = '') => {
    try {
      const list = await listCopilotConversations(q);
      setConversations(list);
      return list as CopilotConv[];
    } catch {
      return [];
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    void refreshList(search);
  }, [open, search, refreshList]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onOpenChange(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onOpenChange]);

  const loadConversation = async (id: string) => {
    setActiveConvId(id);
    try {
      const conv = await getCopilotConversation(id);
      setMessages(conv.messages || []);
    } catch {
      setMessages([]);
    }
  };

  const handleNew = async () => {
    const conv = await createCopilotConversation('New Investigation');
    setActiveConvId(conv.id);
    setMessages([]);
    void refreshList(search);
  };

  const handleDelete = async (id: string) => {
    await deleteCopilotConversation(id);
    if (activeConvId === id) {
      setActiveConvId(null);
      setMessages([]);
    }
    void refreshList(search);
  };

  const handleSend = async (overrideText?: string) => {
    const text = (overrideText ?? input).trim();
    if (!text || streaming) return;
    if (!overrideText) setInput('');

    let targetId = activeConvId;
    if (!targetId) {
      const created = await createCopilotConversation(text.slice(0, 48));
      targetId = created.id;
      setActiveConvId(targetId);
      void refreshList(search);
    }

    setMessages((prev) => [...prev, { role: 'user', content: text }, { role: 'assistant', content: '' }]);
    setStreaming(true);
    const ctrl = new AbortController();
    abortRef.current = ctrl;

    try {
      await streamCopilotMessage(
        targetId!,
        text,
        context,
        (ev, data) => {
          if (ev === 'token' && typeof data.text === 'string') {
            setMessages((prev) => {
              const next = [...prev];
              const last = next[next.length - 1];
              if (last && last.role === 'assistant') {
                next[next.length - 1] = { ...last, content: last.content + data.text };
              }
              return next;
            });
          } else if (ev === 'done') {
            if (typeof data.ai_status === 'string') setAiStatus(data.ai_status);
            if (data.citations) {
              setMessages((prev) => {
                const next = [...prev];
                const last = next[next.length - 1];
                if (last && last.role === 'assistant') {
                  next[next.length - 1] = { ...last, citations: data.citations as CopilotMsg['citations'] };
                }
                return next;
              });
            }
          }
        },
        ctrl.signal,
      );
    } catch {
      setAiStatus('unavailable');
    } finally {
      setStreaming(false);
      abortRef.current = null;
    }
  };

  if (!open) {
    return (
      <button
        type="button"
        className="copilot-fab"
        onClick={() => onOpenChange(true)}
        aria-label="Open Honeynet Copilot"
      >
        <Bot size={16} aria-hidden="true" />
        <span>Honeynet Copilot</span>
      </button>
    );
  }

  return (
    <aside
      className={`copilot-drawer ${fullscreen ? 'fullscreen' : ''}`}
      aria-label="Honeynet Copilot"
    >
      <header className="copilot-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Bot size={16} aria-hidden="true" />
          <strong>Honeynet Copilot</strong>
          <SeverityBadge
            label={aiStatus === 'ok' ? 'AI Ready' : aiStatus === 'unavailable' ? 'AI Offline' : 'Advisory'}
            variant={aiStatus === 'ok' ? 'active' : aiStatus === 'unavailable' ? 'high' : 'neutral'}
          />
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <button type="button" className="tw-icon-btn" onClick={() => void handleNew()} title="New conversation">
            <Plus size={13} />
          </button>
          <button type="button" className="tw-icon-btn" onClick={() => setFullscreen((v) => !v)} title="Toggle fullscreen">
            {fullscreen ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
          </button>
          <button type="button" className="tw-icon-btn" onClick={() => onOpenChange(false)} aria-label="Close Copilot">
            <X size={13} />
          </button>
        </div>
      </header>

      <div className="copilot-body">
        <div className="copilot-history">
          <SearchInput value={search} onChange={setSearch} placeholder="Search…" ariaLabel="Search conversations" />
          {conversations.map((c) => (
            <div key={c.id} style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
              <button
                type="button"
                className="tw-session-item"
                style={{ padding: '6px 8px', flex: 1 }}
                aria-pressed={activeConvId === c.id}
                onClick={() => void loadConversation(c.id)}
              >
                <span style={{ fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {sanitizeTelemetryText(c.title)}
                </span>
              </button>
              <button
                type="button"
                className="tw-icon-btn"
                style={{ height: 24, padding: '0 4px' }}
                onClick={() => void handleDelete(c.id)}
                aria-label={`Delete ${c.title}`}
              >
                <Trash2 size={11} />
              </button>
            </div>
          ))}
        </div>

        <div className="copilot-chat">
          <div className="copilot-messages">
            {messages.length === 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: 8 }}>
                <p style={{ margin: 0, fontSize: 12.5, color: 'var(--ds-text-secondary)' }}>
                  Ask about recorded sessions, alerts, MITRE candidates, or system health.
                </p>
                {SUGGESTIONS.map((s) => (
                  <button
                    key={s}
                    type="button"
                    className="viewer-button"
                    style={{ textAlign: 'left' }}
                    onClick={() => void handleSend(s)}
                  >
                    {s}
                  </button>
                ))}
              </div>
            )}
            {messages.map((m, idx) => (
              <div key={idx} className={`copilot-msg ${m.role}`}>
                <div>{sanitizeTelemetryText(m.content, streaming && m.role === 'assistant' ? 'Thinking…' : '—')}</div>
                {m.role === 'assistant' && m.content && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 6, flexWrap: 'wrap' }}>
                    <CopyButton value={m.content} label="response" />
                    {(m.citations?.sessions || []).map((sid) => (
                      <button
                        key={sid}
                        type="button"
                        className="tw-evidence-chip"
                        onClick={() => onSelectSession?.(sid)}
                      >
                        {sid}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>

          <div className="copilot-composer">
            <textarea
              className="copilot-textarea"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  void handleSend();
                }
              }}
              placeholder="Ask Honeynet Copilot… (Enter to send, Shift+Enter for newline)"
              maxLength={2000}
            />
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>
                {context?.session_id ? `Context: ${String(context.session_id)}` : 'Global SOC context'}
              </span>
              {streaming ? (
                <button type="button" className="viewer-button" onClick={() => abortRef.current?.abort()}>
                  <Square size={12} /> Stop
                </button>
              ) : (
                <button type="button" className="viewer-button primary" disabled={!input.trim()} onClick={() => void handleSend()}>
                  <Send size={12} /> Send
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
};
