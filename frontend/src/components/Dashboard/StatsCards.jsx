import { useEffect, useState } from 'react'
import client from '../../api/client'

const FALLBACK = {
  total_events_24h: 0,
  critical_events_24h: 0,
  active_alerts: 0,
  top_sources: [],
}

export default function StatsCards() {
  const [stats, setStats] = useState(FALLBACK)

  useEffect(() => {
    client.get('/dashboard/stats').then((res) => setStats(res.data)).catch(() => setStats(FALLBACK))
  }, [])

  const cards = [
    { label: 'Événements', value: stats.total_events_24h, hint: 'collectés' },
    { label: 'Critiques', value: stats.critical_events_24h, tone: 'critical', hint: 'priorité max' },
    { label: 'Alertes', value: stats.active_alerts, tone: 'high', hint: 'ouvertes' },
    { label: 'Sources', value: stats.top_sources.slice(0, 3).join(' · ') || 'NVD', hint: 'actives', text: true },
  ]

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 14 }} className="fade-in">
      {cards.map((c, i) => (
        <div key={c.label} className="card" style={{ animationDelay: `${i * 0.05}s` }}>
          <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 10 }}>{c.label}</div>
          <div
            style={{
              fontFamily: c.text ? 'var(--font-sans)' : 'var(--font-mono)',
              fontSize: c.text ? 15 : 28,
              fontWeight: 600,
              color: c.tone === 'critical' ? 'var(--critical)' : c.tone === 'high' ? 'var(--accent)' : 'var(--text-primary)',
              lineHeight: 1.2,
            }}
          >
            {c.value}
          </div>
          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 8 }}>{c.hint}</div>
        </div>
      ))}
    </div>
  )
}
