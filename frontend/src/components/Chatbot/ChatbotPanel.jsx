import { useEffect, useRef, useState } from 'react'
import client from '../../api/client'

const SUGGESTIONS = [
  'Comment détecter un SMS phishing bancaire au Maroc ?',
  'Explique la corrélation de campagnes de fraude',
  'Quelles sont les capitales du Maghreb ?',
  'Écris une fonction Python qui calcule un checksum',
]

export default function ChatbotPanel({ floating = false, embedded = false, open, onClose }) {
  const [messages, setMessages] = useState([
    {
      role: 'assistant',
      content:
        'Assistant IntelFusion (Llama via Groq) — questions cybersécurité (RAG) et questions générales. Posez ce que vous voulez.',
    },
  ])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const [chatMode, setChatMode] = useState('auto') // auto | cyber | general
  const bottomRef = useRef(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages, loading])

  async function send(text = input) {
    if (!text.trim()) return
    const userMsg = { role: 'user', content: text.trim() }
    setMessages((m) => [...m, userMsg])
    setInput('')
    setLoading(true)
    try {
      const { data } = await client.post('/chatbot/query', {
        message: userMsg.content,
        mode: chatMode,
      })
      setMessages((m) => [...m, {
        role: 'assistant',
        content: data.answer,
        confidence: data.confidence,
        sources: data.sources || [],
        flags: data.security_flags,
        mode: data.mode,
      }])
    } catch {
      setMessages((m) => [...m, { role: 'assistant', content: "Le backend n'est pas joignable." }])
    } finally {
      setLoading(false)
    }
  }

  async function uploadDoc(file) {
    if (!file) return
    const form = new FormData()
    form.append('file', file)
    try {
      await client.post('/rag/upload', form)
      setMessages((m) => [...m, { role: 'assistant', content: `Document « ${file.name} » indexé dans la base RAG.` }])
    } catch {
      setMessages((m) => [...m, { role: 'assistant', content: "Échec d'indexation du document." }])
    }
  }

  const modeLabel = { auto: 'Auto', cyber: 'Cyber RAG', general: 'Llama libre' }

  const panel = (
    <aside
      className={floating ? 'glass' : undefined}
      style={{
        width: floating ? 400 : embedded ? '100%' : 340,
        height: embedded ? '100%' : undefined,
        ...(floating
          ? {
              position: 'fixed',
              right: 24,
              bottom: 88,
              height: 560,
              zIndex: 40,
              borderRadius: 18,
              overflow: 'hidden',
              display: open === false ? 'none' : 'flex',
              flexDirection: 'column',
            }
          : {
              borderLeft: embedded ? 'none' : '1px solid var(--border)',
              background: embedded ? 'transparent' : 'var(--bg-panel)',
              display: 'flex',
              flexDirection: 'column',
              flexShrink: 0,
              backdropFilter: embedded ? undefined : 'blur(16px)',
            }),
      }}
    >
      {!embedded && (
      <div style={{ padding: '14px 16px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <div style={{ fontSize: 14, fontWeight: 600 }}>AI Analyst · Llama</div>
          <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>Groq · cyber RAG ou général</div>
        </div>
        <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <select
            value={chatMode}
            onChange={(e) => setChatMode(e.target.value)}
            title="Mode de réponse"
            style={{
              fontSize: 11,
              padding: '4px 6px',
              borderRadius: 8,
              border: '1px solid var(--border)',
              background: 'var(--bg-elevated)',
              color: 'var(--text-secondary)',
              maxWidth: 110,
            }}
          >
            <option value="auto">Auto</option>
            <option value="cyber">Cyber RAG</option>
            <option value="general">Llama libre</option>
          </select>
          <label className="btn-ghost" style={{ padding: '4px 8px', fontSize: 11, cursor: 'pointer' }}>
            📄
            <input type="file" accept=".txt,.md,.log,.csv" hidden onChange={(e) => uploadDoc(e.target.files?.[0])} />
          </label>
          {floating && onClose && (
            <button className="btn-ghost" onClick={onClose} style={{ padding: '4px 10px' }}>✕</button>
          )}
        </div>
      </div>
      )}

      {embedded && (
        <div style={{ padding: '8px 16px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <select
            value={chatMode}
            onChange={(e) => setChatMode(e.target.value)}
            style={{
              fontSize: 12,
              padding: '4px 8px',
              borderRadius: 8,
              border: '1px solid var(--border)',
              background: 'var(--bg-elevated)',
              color: 'var(--text-secondary)',
            }}
          >
            <option value="auto">Auto (détecte cyber / général)</option>
            <option value="cyber">Cyber RAG uniquement</option>
            <option value="general">Llama libre (hors cyber)</option>
          </select>
          <label className="btn-ghost" style={{ padding: '4px 8px', fontSize: 11, cursor: 'pointer', flexShrink: 0 }}>
            Indexer
            <input type="file" accept=".txt,.md,.log,.csv" hidden onChange={(e) => uploadDoc(e.target.files?.[0])} />
          </label>
        </div>
      )}

      <div style={{ flex: 1, overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
        {messages.map((m, i) => (
          <div
            key={i}
            style={{
              alignSelf: m.role === 'user' ? 'flex-end' : 'flex-start',
              maxWidth: '94%',
              background: m.role === 'user' ? 'var(--accent-bg)' : 'rgba(8,9,14,0.55)',
              border: '1px solid var(--border)',
              borderRadius: 12,
              padding: '9px 12px',
              fontSize: 13,
              lineHeight: 1.5,
              whiteSpace: 'pre-wrap',
            }}
          >
            {m.content}
            {(m.confidence !== undefined || m.mode) && (
              <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 5, fontFamily: 'var(--font-mono)' }}>
                {m.mode ? `${m.mode === 'general' ? 'Llama libre' : m.mode === 'cyber' ? 'Cyber RAG' : m.mode} · ` : ''}
                {m.confidence !== undefined ? `confiance ${(m.confidence * 100).toFixed(0)}%` : ''}
              </div>
            )}
            {m.sources?.length > 0 && (
              <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 4 }}>
                {m.sources.map((s, j) => (
                  <div key={j} style={{
                    fontSize: 10,
                    padding: '5px 8px',
                    borderRadius: 8,
                    background: 'var(--teal-bg)',
                    border: '1px solid rgba(61,186,160,0.25)',
                    color: 'var(--text-secondary)',
                  }}>
                    <strong style={{ color: 'var(--teal)' }}>{s.title || s.label}</strong>
                    <span style={{ opacity: 0.7 }}> · {s.doc_type || 'doc'}{s.score != null ? ` · ${s.score}` : ''}</span>
                    <div>{s.excerpt}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
        {loading && (
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {chatMode === 'general' ? 'Llama répond…' : 'Analyse en cours…'}
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {messages.length < 3 && (
        <div style={{ padding: '0 14px 8px', display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {SUGGESTIONS.map((s) => (
            <button key={s} className="btn-ghost" style={{ fontSize: 11, padding: '5px 8px' }} onClick={() => send(s)}>
              {s}
            </button>
          ))}
        </div>
      )}

      <div style={{ padding: 12, borderTop: '1px solid var(--border)', display: 'flex', gap: 8 }}>
        <input
          placeholder={chatMode === 'general' ? 'Question libre (Llama)…' : chatMode === 'cyber' ? 'Question CTI / playbook…' : `Question (${modeLabel[chatMode]})…`}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && send()}
        />
        <button className="btn" onClick={() => send()} disabled={loading}>→</button>
      </div>
    </aside>
  )

  return panel
}

export function ChatFab({ open, onToggle }) {
  return (
    <button
      onClick={onToggle}
      className="btn"
      style={{
        position: 'fixed',
        right: 24,
        bottom: 24,
        zIndex: 41,
        width: 56,
        height: 56,
        borderRadius: 18,
        fontSize: 22,
        padding: 0,
        boxShadow: 'var(--glow)',
      }}
      aria-label="Ouvrir AI Analyst"
      title="AI Analyst · Llama"
    >
      {open ? '✕' : '✦'}
    </button>
  )
}
