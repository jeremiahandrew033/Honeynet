import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Bot,
  Check,
  Maximize2,
  Minimize2,
  Pencil,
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
  renameCopilotConversation,
  streamCopilotMessage,
} from './api';
import { CopyButton, SearchInput, SeverityBadge } from './TablePrimitives';
import { sanitizeTelemetryText } from './tableUtils';
import './HoneynetCopilot.css';

interface CopilotMsg {
  id?: number;
  role: 'user' | 'assistant';
  content: string;
  status?: 'ok' | 'incomplete' | 'unavailable' | 'disabled' | 'busy' | 'error';
  detail?: string;
  citations?: { sessions?: string[]; events?: number[]; ai_status?: string };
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
  onSelectSession?: (sessionId: string, eventId?: number) => void;
}

const DEFAULT_SUGGESTIONS = [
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
  const [editingConvId, setEditingConvId] = useState<string | null>(null);
  const [editingTitle, setEditingTitle] = useState<string>('');
  const [clearedSessionId, setClearedSessionId] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const messagesRef = useRef<HTMLDivElement | null>(null);
  const pinnedBottomRef = useRef<boolean>(true);

  const rawContextSessionId = typeof context?.session_id === 'string' && context.session_id.trim() ? context.session_id.trim() : null;
  const contextSessionId = rawContextSessionId && rawContextSessionId !== clearedSessionId ? rawContextSessionId : null;
  const effectiveContext = useMemo(() => {
    if (!context) return undefined;
    if (contextSessionId) return context;
    const copy = { ...context };
    delete copy.session_id;
    return copy;
  }, [context, contextSessionId]);
  const contextTimeRange = typeof context?.time_range === 'string' && context.time_range.trim() ? context.time_range.trim() : null;

  const suggestions = useMemo(() => {
    if (contextSessionId) {
      return [
        `Summarize this session (${contextSessionId}).`,
        `Why was session ${contextSessionId} flagged?`,
        `What evidence supports the classification for ${contextSessionId}?`,
        `Have we observed similar activity to ${contextSessionId} before?`,
        `Explain the mapped MITRE techniques for ${contextSessionId}.`,
      ];
    }
    return DEFAULT_SUGGESTIONS;
  }, [contextSessionId]);

  useEffect(() => {
    if (!pinnedBottomRef.current) return;
    const el = messagesRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages, streaming]);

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
    if (editingConvId === id) {
      setEditingConvId(null);
      setEditingTitle('');
    }
    void refreshList(search);
  };

  const handleBeginRename = (conv: CopilotConv) => {
    setEditingConvId(conv.id);
    setEditingTitle(conv.title);
  };

  const handleSaveRename = async (id: string) => {
    const cleanTitle = editingTitle.trim();
    setEditingConvId(null);
    if (!cleanTitle) return;
    try {
      await renameCopilotConversation(id, cleanTitle);
      void refreshList(search);
    } catch {
      /* ignore rename failure */
    }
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
    let receivedTerminalDone = false;

    const markAssistantStatus = (status: CopilotMsg['status'], detail?: string, citations?: CopilotMsg['citations']) => {
      setMessages((prev) => {
        const next = [...prev];
        const last = next[next.length - 1];
        if (last && last.role === 'assistant') {
          next[next.length - 1] = {
            ...last,
            status,
            detail: detail ?? last.detail,
            citations: citations ?? last.citations,
            content:
              last.content ||
              (status === 'incomplete'
                ? '[Generation interrupted before completion]'
                : status === 'busy'
                  ? detail || 'Copilot is busy with another request.'
                  : '[Local AI response unavailable]'),
          };
        }
        return next;
      });
    };

    try {
      await streamCopilotMessage(
        targetId!,
        text,
        effectiveContext,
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
          } else if (ev === 'error') {
            const st = (typeof data.ai_status === 'string' ? data.ai_status : 'incomplete') as CopilotMsg['status'];
            const detail = typeof data.detail === 'string' ? data.detail : 'Local AI stream interrupted.';
            setAiStatus(st || 'incomplete');
            markAssistantStatus(st || 'incomplete', detail);
          } else if (ev === 'done') {
            receivedTerminalDone = true;
            const st = (typeof data.ai_status === 'string' ? data.ai_status : 'incomplete') as CopilotMsg['status'];
            const detail = typeof data.detail === 'string' ? data.detail : undefined;
            setAiStatus(st || 'incomplete');
            markAssistantStatus(st || 'incomplete', detail, data.citations as CopilotMsg['citations'] | undefined);
          }
        },
        ctrl.signal,
      );
      if (!receivedTerminalDone) {
        const aborted = ctrl.signal.aborted;
        setAiStatus('incomplete');
        markAssistantStatus('incomplete', aborted ? 'Generation stopped by analyst.' : 'Stream ended without completion.');
      }
    } catch {
      const aborted = ctrl.signal.aborted;
      setAiStatus(aborted ? 'incomplete' : 'unavailable');
      markAssistantStatus(
        aborted ? 'incomplete' : 'unavailable',
        aborted ? 'Generation stopped by analyst.' : 'Unable to reach Copilot stream.',
      );
    } finally {
      setStreaming(false);
      abortRef.current = null;
    }
  };

  if (!open) {
    return null;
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
            label={
              aiStatus === 'ok'
                ? 'AI Verified'
                : aiStatus === 'incomplete'
                  ? 'Incomplete'
                  : aiStatus === 'unavailable'
                    ? 'AI Offline · Fallback'
                    : aiStatus === 'disabled'
                      ? 'Deterministic Fallback'
                      : 'Advisory'
            }
            variant={
              aiStatus === 'ok'
                ? 'active'
                : aiStatus === 'incomplete'
                  ? 'medium'
                  : aiStatus === 'unavailable'
                    ? 'high'
                    : 'neutral'
            }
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

      <div
        role="status"
        style={{
          padding: '6px 14px',
          borderBottom: '1px solid var(--ds-border)',
          background: 'var(--ds-bg)',
          fontSize: 12,
          color: 'var(--ds-text-secondary)',
          display: 'flex',
          alignItems: 'center',
          gap: 8,
        }}
      >
        {contextSessionId ? (
          <span className="soc-filter-chip">
            <span>Session: {sanitizeTelemetryText(contextSessionId)}</span>
            <button type="button" aria-label="Clear session context" onClick={() => setClearedSessionId(rawContextSessionId)}>
              <X size={11} />
            </button>
          </span>
        ) : (
          <span>Context: Global SOC ({sanitizeTelemetryText(contextTimeRange || '24h')})</span>
        )}
      </div>

      <div className="copilot-body">
        <div className="copilot-history">
          <SearchInput value={search} onChange={setSearch} placeholder="Search…" ariaLabel="Search conversations" />
          {conversations.map((c) => (
            <div key={c.id} style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
              {editingConvId === c.id ? (
                <>
                  <input
                    className="soc-search-input"
                    style={{ flex: 1, height: 26, fontSize: 12, padding: '0 6px' }}
                    aria-label="Rename conversation"
                    value={editingTitle}
                    onChange={(e) => setEditingTitle(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        void handleSaveRename(c.id);
                      } else if (e.key === 'Escape') {
                        e.stopPropagation();
                        setEditingConvId(null);
                      }
                    }}
                    autoFocus
                  />
                  <button
                    type="button"
                    className="tw-icon-btn"
                    style={{ height: 24, padding: '0 4px' }}
                    onClick={() => void handleSaveRename(c.id)}
                    aria-label="Save conversation title"
                  >
                    <Check size={11} />
                  </button>
                </>
              ) : (
                <>
                  <button
                    type="button"
                    className="tw-session-item"
                    style={{ padding: '6px 8px', flex: 1, minWidth: 0 }}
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
                    onClick={() => handleBeginRename(c)}
                    aria-label={`Rename ${c.title}`}
                    title="Rename conversation"
                  >
                    <Pencil size={11} />
                  </button>
                  <button
                    type="button"
                    className="tw-icon-btn"
                    style={{ height: 24, padding: '0 4px' }}
                    onClick={() => void handleDelete(c.id)}
                    aria-label={`Delete ${c.title}`}
                    title="Delete conversation"
                  >
                    <Trash2 size={11} />
                  </button>
                </>
              )}
            </div>
          ))}
        </div>

        <div className="copilot-chat">
          <div
          ref={messagesRef}
          className="copilot-messages"
          onScroll={() => {
            const el = messagesRef.current;
            if (!el) return;
            pinnedBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 36;
          }}
        >
            {messages.length === 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: 8 }}>
                <p style={{ margin: 0, fontSize: 12.5, color: 'var(--ds-text-secondary)' }}>
                  Ask about recorded sessions, alerts, MITRE candidates, or system health.
                </p>
                {suggestions.map((s) => (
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
            {messages.map((m, idx) => {
              const msgStatus = m.status || (m.citations?.ai_status as CopilotMsg['status']);
              const lastUserQuestion =
                m.role === 'assistant' && idx > 0 && messages[idx - 1]?.role === 'user'
                  ? messages[idx - 1].content
                  : undefined;
              return (
                <div key={idx} className={`copilot-msg ${m.role}`}>
                  {m.role === 'assistant' && msgStatus && msgStatus !== 'ok' && (
                    <div style={{ marginBottom: 4, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <SeverityBadge
                        label={
                          msgStatus === 'incomplete'
                            ? 'Incomplete generation'
                            : msgStatus === 'disabled' || msgStatus === 'unavailable'
                              ? 'Deterministic fallback'
                              : 'Stream warning'
                        }
                        variant={msgStatus === 'incomplete' ? 'medium' : 'neutral'}
                      />
                      {m.detail && (
                        <span style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>
                          {sanitizeTelemetryText(m.detail)}
                        </span>
                      )}
                    </div>
                  )}
                  <div>{sanitizeTelemetryText(m.content, streaming && m.role === 'assistant' ? 'Thinking…' : '—')}</div>
                  {m.role === 'assistant' && m.content && (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 6, flexWrap: 'wrap' }}>
                      <CopyButton value={m.content} label="response" />
                      {!streaming && (msgStatus === 'incomplete' || msgStatus === 'unavailable') && lastUserQuestion && (
                        <button
                          type="button"
                          className="viewer-button"
                          style={{ fontSize: 11, padding: '2px 8px' }}
                          onClick={() => void handleSend(lastUserQuestion)}
                        >
                          Retry
                        </button>
                      )}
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
                      {(m.citations?.events || []).map((eid) => {
                        const targetSid = contextSessionId || m.citations?.sessions?.[0];
                        return (
                          <button
                            key={`ev-${eid}`}
                            type="button"
                            className="tw-evidence-chip"
                            disabled={!targetSid}
                            onClick={() => targetSid && onSelectSession?.(targetSid, eid)}
                            title={targetSid ? `Open event #${eid} in session ${targetSid}` : `Cited event #${eid}`}
                          >
                            #{eid}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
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
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 11, color: 'var(--ds-text-muted)' }}>
                {contextSessionId
                  ? `Session: ${sanitizeTelemetryText(contextSessionId)}`
                  : 'Global SOC context'}
                {contextTimeRange ? ` · Window: ${sanitizeTelemetryText(contextTimeRange)}` : ''}
                {` · Tab: ${sanitizeTelemetryText(String(context?.active_tab || 'workspace'))}`}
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
