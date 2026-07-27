import { useEffect, useState } from 'react'
import client from '../api/client'

export default function AlertsPage() {
  const [alerts, setAlerts] = useState([])

  async function load() {
    try {
      const { data } = await client.get('/alerts')
      setAlerts(data || [])
    } catch {
      setAlerts([])
    }
  }

  useEffect(() => { load() }, [])

  async function setStatus(id, status) {
    await client.patch(`/alerts/${id}`, { status })
    load()
  }

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div className="section-title">File d'alertes</div>
      {!alerts.length && (
        <div className="card" style={{ color: 'var(--text-secondary)', fontSize: 14 }}>
          Aucune alerte pour le moment.
        </div>
      )}
      {alerts.map((a) => (
        <div key={a.id} className="card" style={{ display: 'flex', justifyContent: 'space-between', gap: 16, alignItems: 'flex-start' }}>
          <div>
            <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginBottom: 6 }}>
              <span className={`severity-${a.severity}`} style={{ fontSize: 11, fontFamily: 'var(--font-mono)', textTransform: 'uppercase' }}>
                {a.severity}
              </span>
              <span style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{a.status}</span>
            </div>
            <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 4 }}>{a.title}</div>
            <div style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.45 }}>{a.message}</div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, flexShrink: 0 }}>
            {a.status === 'new' && (
              <button className="btn-ghost" style={{ fontSize: 12 }} onClick={() => setStatus(a.id, 'acknowledged')}>
                Accuser
              </button>
            )}
            {a.status !== 'resolved' && (
              <button className="btn" style={{ fontSize: 12, padding: '8px 12px' }} onClick={() => setStatus(a.id, 'resolved')}>
                Résoudre
              </button>
            )}
          </div>
        </div>
      ))}
    </div>
  )
}
