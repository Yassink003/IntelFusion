import { useEffect, useState } from 'react'
import client from '../api/client'

export default function ReportsPage() {
  const [reports, setReports] = useState([])
  const [active, setActive] = useState(null)

  useEffect(() => {
    client.get('/knowledge/reports').then((r) => {
      setReports(r.data)
      if (r.data?.[0]) setActive(r.data[0])
    }).catch(() => setReports([]))
  }, [])

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '280px 1fr', gap: 14, minHeight: 480 }}>
      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        <div style={{ padding: '14px 16px', borderBottom: '1px solid var(--border)', fontWeight: 600 }}>
          Reports
        </div>
        {!reports.length ? (
          <div style={{ padding: 16, fontSize: 13, color: 'var(--text-muted)' }}>
            Aucun rapport généré pour l&apos;instant.
          </div>
        ) : (
          <div style={{ maxHeight: '70vh', overflowY: 'auto' }}>
            {reports.map((r) => (
              <button
                key={`${r.kind}-${r.id}`}
                onClick={() => setActive(r)}
                style={{
                  display: 'block',
                  width: '100%',
                  textAlign: 'left',
                  border: 'none',
                  borderBottom: '1px solid var(--border)',
                  background: active?.id === r.id && active?.kind === r.kind ? 'var(--accent-bg)' : 'transparent',
                  color: 'inherit',
                  padding: '12px 14px',
                  cursor: 'pointer',
                  fontFamily: 'inherit',
                }}
              >
                <div style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                  {r.kind === 'campaign_cti' ? 'CAMPAGNE' : 'CFI'}
                </div>
                <div style={{ fontSize: 13, fontWeight: 600, marginTop: 2 }}>{r.title}</div>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="card" style={{ overflow: 'auto', maxHeight: '75vh' }}>
        {!active ? (
          <div style={{ color: 'var(--text-muted)' }}>Sélectionnez un rapport.</div>
        ) : (
          <>
            <h3 style={{ marginTop: 0 }}>{active.title}</h3>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 16 }}>
              {active.created_at} · {active.severity}
            </div>
            <pre style={{
              whiteSpace: 'pre-wrap',
              fontFamily: 'var(--font-sans)',
              fontSize: 13.5,
              lineHeight: 1.6,
              margin: 0,
            }}
            >
              {active.markdown || 'Rapport vide.'}
            </pre>
          </>
        )}
      </div>
    </div>
  )
}
