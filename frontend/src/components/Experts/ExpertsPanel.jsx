import { useEffect, useState } from 'react'
import client from '../../api/client'
import ExpertAvatar from './ExpertAvatar.jsx'

export default function ExpertsPanel() {
  const [experts, setExperts] = useState([])
  const [selected, setSelected] = useState(null)
  const [message, setMessage] = useState('')
  const [thread, setThread] = useState([])
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    client.get('/experts').then((res) => setExperts(res.data || [])).catch(() => setExperts([]))
  }, [])

  function openExpert(expert) {
    setSelected(expert)
    setThread([{
      role: 'assistant',
      content: `Bonjour, je suis ${expert.name}, ${expert.title}. Comment puis-je vous aider sur ${expert.specialty} ?`,
    }])
    setMessage('')
  }

  async function consult() {
    if (!selected || !message.trim()) return
    if (selected.status === 'offline') return
    const userMsg = message.trim()
    setThread((t) => [...t, { role: 'user', content: userMsg }])
    setMessage('')
    setLoading(true)
    try {
      const { data } = await client.post(`/experts/${selected.id}/consult`, { message: userMsg })
      setThread((t) => [...t, { role: 'assistant', content: data.answer, confidence: data.confidence }])
    } catch (err) {
      const detail = err.response?.data?.detail || "Impossible de joindre l'expert."
      setThread((t) => [...t, { role: 'assistant', content: detail }])
    } finally {
      setLoading(false)
    }
  }

  async function escalateToTicket() {
    if (!selected) return
    const summary = thread.map((m) => `${m.role}: ${m.content}`).join('\n').slice(0, 2000)
    await client.post('/tickets', {
      title: `Consultation ${selected.name}`,
      description: `Escalade depuis module Experts`,
      severity: 'high',
      priority: 'P2',
      assigned_expert_id: selected.id,
      source: 'experts',
      chat_summary: summary,
      stix_labels: 'incident,consultation',
    })
    alert(`Ticket créé et assigné à ${selected.name}`)
  }

  return (
    <div className="fade-in" style={{ display: 'grid', gridTemplateColumns: selected ? '1fr 1.1fr' : '1fr', gap: 16 }}>
      <div>
        <div className="section-title">Équipe d'experts</div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: 12 }}>
          {experts.map((e) => (
            <button
              key={e.id}
              onClick={() => openExpert(e)}
              className="card"
              style={{
                textAlign: 'left',
                cursor: 'pointer',
                borderColor: selected?.id === e.id ? 'var(--border-strong)' : undefined,
                background: selected?.id === e.id ? 'var(--accent-bg)' : undefined,
              }}
            >
              <div style={{ display: 'flex', gap: 14, alignItems: 'center', marginBottom: 12 }}>
                <ExpertAvatar logoKey={e.logo_key} color={e.avatar_color} name={e.name} size={52} />
                <div>
                  <div style={{ fontWeight: 600, fontSize: 15 }}>{e.name}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{e.title}</div>
                </div>
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 10 }}>{e.specialty}</div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className={`status-${e.status}`} style={{ fontSize: 11, fontFamily: 'var(--font-mono)', textTransform: 'uppercase' }}>
                  ● {e.status}
                </span>
                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>{e.years_experience} ans · {e.languages}</span>
              </div>
            </button>
          ))}
        </div>
      </div>

      {selected && (
        <div className="card" style={{ display: 'flex', flexDirection: 'column', minHeight: 420 }}>
          <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: 12, marginBottom: 12, display: 'flex', gap: 12, alignItems: 'center' }}>
            <ExpertAvatar logoKey={selected.logo_key} color={selected.avatar_color} name={selected.name} size={48} />
            <div style={{ flex: 1 }}>
              <div style={{ fontWeight: 600 }}>{selected.name}</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{selected.bio}</div>
            </div>
            <button className="btn-ghost" style={{ fontSize: 11 }} onClick={escalateToTicket}>Créer ticket</button>
          </div>
          <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 12 }}>
            {thread.map((m, i) => (
              <div
                key={i}
                style={{
                  alignSelf: m.role === 'user' ? 'flex-end' : 'flex-start',
                  maxWidth: '88%',
                  background: m.role === 'user' ? 'var(--accent-bg)' : 'rgba(8,9,14,0.5)',
                  border: '1px solid var(--border)',
                  borderRadius: 12,
                  padding: '9px 12px',
                  fontSize: 13,
                  lineHeight: 1.5,
                }}
              >
                {m.content}
              </div>
            ))}
            {loading && <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>L'expert rédige…</div>}
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <input
              placeholder={selected.status === 'offline' ? 'Expert hors ligne' : 'Votre question…'}
              value={message}
              disabled={selected.status === 'offline' || loading}
              onChange={(e) => setMessage(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && consult()}
            />
            <button className="btn" onClick={consult} disabled={selected.status === 'offline' || loading}>
              Envoyer
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
