import { useEffect, useState } from 'react'
import client from '../api/client'
import ExpertAvatar from '../components/Experts/ExpertAvatar.jsx'

export default function TicketsPage() {
  const [tickets, setTickets] = useState([])
  const [experts, setExperts] = useState([])
  const [form, setForm] = useState({ title: '', description: '', severity: 'high', priority: 'P2', assigned_expert_id: '' })

  async function load() {
    const [t, e] = await Promise.all([
      client.get('/tickets'),
      client.get('/experts'),
    ])
    setTickets(t.data || [])
    setExperts(e.data || [])
  }

  useEffect(() => { load().catch(() => {}) }, [])

  async function create(e) {
    e.preventDefault()
    await client.post('/tickets', {
      ...form,
      assigned_expert_id: form.assigned_expert_id || null,
    })
    setForm({ title: '', description: '', severity: 'high', priority: 'P2', assigned_expert_id: '' })
    load()
  }

  async function setStatus(id, status) {
    await client.patch(`/tickets/${id}`, { status })
    load()
  }

  async function assign(id, expertId) {
    await client.patch(`/tickets/${id}`, { assigned_expert_id: expertId })
    load()
  }

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="section-title">Nouveau ticket / escalation</div>
        <form onSubmit={create} style={{ display: 'grid', gridTemplateColumns: '2fr 1fr 1fr 1.2fr auto', gap: 8 }}>
          <input placeholder="Titre incident" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} required />
          <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
            {['critical', 'high', 'medium', 'low'].map((s) => <option key={s}>{s}</option>)}
          </select>
          <select value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })}>
            {['P1', 'P2', 'P3'].map((s) => <option key={s}>{s}</option>)}
          </select>
          <select value={form.assigned_expert_id} onChange={(e) => setForm({ ...form, assigned_expert_id: e.target.value })}>
            <option value="">Assigner…</option>
            {experts.map((ex) => <option key={ex.id} value={ex.id}>{ex.name}</option>)}
          </select>
          <button className="btn" type="submit">Créer</button>
        </form>
        <textarea
          rows={2}
          style={{ marginTop: 8 }}
          placeholder="Description / contexte"
          value={form.description}
          onChange={(e) => setForm({ ...form, description: e.target.value })}
        />
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {tickets.map((t) => {
          const expert = experts.find((x) => x.id === t.assigned_expert_id)
          return (
            <div key={t.id} className="card" style={{ borderColor: t.sla_breached ? 'var(--critical)' : undefined }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, alignItems: 'flex-start' }}>
                <div style={{ display: 'flex', gap: 12 }}>
                  {expert && <ExpertAvatar logoKey={expert.logo_key} color={expert.avatar_color} name={expert.name} size={44} />}
                  <div>
                    <div style={{ fontWeight: 600 }}>{t.title}</div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: 4 }}>
                      {t.priority} · {t.status} · SLA {t.sla_hours}h
                      {t.sla_breached && <span style={{ color: 'var(--critical)' }}> · BREACH</span>}
                      {t.source === 'chatbot' && ' · via chatbot'}
                    </div>
                    {t.chat_summary && (
                      <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 8, maxWidth: 640 }}>
                        {t.chat_summary.slice(0, 220)}
                      </div>
                    )}
                    <div style={{ display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' }}>
                      {(t.stix_labels || []).map((l) => <span key={l} className="pill">{l}</span>)}
                    </div>
                  </div>
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, alignItems: 'flex-end' }}>
                  <span className={`severity-${t.severity}`} style={{ fontSize: 11, textTransform: 'uppercase', fontFamily: 'var(--font-mono)' }}>{t.severity}</span>
                  <select
                    style={{ fontSize: 12, width: 160 }}
                    value={t.assigned_expert_id || ''}
                    onChange={(e) => assign(t.id, e.target.value)}
                  >
                    <option value="">Non assigné</option>
                    {experts.map((ex) => <option key={ex.id} value={ex.id}>{ex.name}</option>)}
                  </select>
                  {t.status !== 'resolved' && (
                    <button className="btn" style={{ fontSize: 12, padding: '7px 12px' }} onClick={() => setStatus(t.id, 'resolved')}>
                      Résoudre
                    </button>
                  )}
                  {t.status === 'open' && (
                    <button className="btn-ghost" style={{ fontSize: 12 }} onClick={() => setStatus(t.id, 'in_progress')}>
                      Prendre en charge
                    </button>
                  )}
                </div>
              </div>
            </div>
          )
        })}
        {!tickets.length && <div className="card" style={{ color: 'var(--text-secondary)' }}>Aucun ticket. Escaladez depuis le chatbot ou créez-en un.</div>}
      </div>
    </div>
  )
}
