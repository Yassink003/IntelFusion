import { useEffect, useState } from 'react'
import client from '../../api/client'

const DEMO_EVENTS = [
  { id: 1, source: 'NVD', title: 'CVE-2026-11342 — RCE dans un composant web courant', severity: 'critical' },
  { id: 2, source: 'MISP', title: 'Campagne de phishing ciblant le secteur bancaire', severity: 'high' },
  { id: 3, source: 'OTX', title: 'Nouvelle famille de malware Android détectée', severity: 'medium' },
]

export default function AlertsFeed() {
  const [events, setEvents] = useState(DEMO_EVENTS)

  useEffect(() => {
    client.get('/cti/events?limit=10').then((res) => {
      if (res.data?.length) setEvents(res.data)
    }).catch(() => {})
  }, [])

  return (
    <div className="card">
      <div style={{ fontSize: 14, fontWeight: 500, marginBottom: 14 }}>Derniers événements</div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {events.map((e) => (
          <div key={e.id} style={{
            display: 'flex', justifyContent: 'space-between', alignItems: 'center',
            padding: '10px 12px', borderRadius: 8, background: 'var(--bg-panel-2)',
          }}>
            <div>
              <div style={{ fontSize: 13 }}>{e.title}</div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{e.source}</div>
            </div>
            <span className={`severity-${e.severity}`} style={{ fontSize: 11, textTransform: 'uppercase', fontFamily: 'var(--font-mono)' }}>
              {e.severity}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
