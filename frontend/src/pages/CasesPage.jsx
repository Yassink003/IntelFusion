import { useEffect, useState } from 'react'
import client from '../api/client'

const SEV = {
  critical: 'var(--critical)',
  high: 'var(--warning)',
  medium: 'var(--accent)',
  low: 'var(--teal)',
}

export default function CasesPage({ onNavigate }) {
  const [cases, setCases] = useState([])
  const [selected, setSelected] = useState(null)

  useEffect(() => {
    client.get('/knowledge/cases').then((r) => setCases(r.data)).catch(() => setCases([]))
  }, [])

  return (
    <div style={{ display: 'grid', gridTemplateColumns: selected ? '1fr 1.1fr' : '1fr', gap: 14 }}>
      <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
        <div style={{ padding: '14px 16px', borderBottom: '1px solid var(--border)', fontWeight: 600 }}>
          Cases · dossiers fraude
        </div>
        {!cases.length ? (
          <div style={{ padding: 20, color: 'var(--text-muted)', fontSize: 13 }}>
            Aucun case. Créez un signalement dans Fraud Intelligence.
          </div>
        ) : (
          <div style={{ maxHeight: '70vh', overflowY: 'auto' }}>
            {cases.map((c) => (
              <button
                key={c.id}
                onClick={() => setSelected(c)}
                style={{
                  display: 'block',
                  width: '100%',
                  textAlign: 'left',
                  border: 'none',
                  borderBottom: '1px solid var(--border)',
                  background: selected?.id === c.id ? 'var(--accent-bg)' : 'transparent',
                  color: 'inherit',
                  padding: '12px 16px',
                  cursor: 'pointer',
                  fontFamily: 'inherit',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>
                    {c.case_id}
                  </span>
                  <span style={{ fontSize: 11, color: SEV[c.severity] || 'var(--text-muted)' }}>
                    {c.severity} · {c.risk_score}
                  </span>
                </div>
                <div style={{ fontWeight: 600, marginTop: 4 }}>{c.title}</div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                  {(c.raw_content || '').slice(0, 100)}
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {selected && (
        <div className="card" style={{ overflow: 'auto', maxHeight: '75vh' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 12 }}>
            <div>
              <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>
                {selected.case_id}
              </div>
              <h3 style={{ margin: '4px 0 0' }}>{selected.title}</h3>
            </div>
            <button className="btn-ghost" onClick={() => onNavigate?.('cfi')}>Ouvrir CFI</button>
          </div>
          <div style={{ fontSize: 13, whiteSpace: 'pre-wrap', color: 'var(--text-secondary)', marginBottom: 16 }}>
            {selected.raw_content}
          </div>
          {selected.investigation_report && (
            <>
              <div style={{ fontWeight: 600, marginBottom: 8 }}>Rapport d&apos;investigation</div>
              <pre style={{
                whiteSpace: 'pre-wrap',
                fontFamily: 'var(--font-sans)',
                fontSize: 13,
                lineHeight: 1.55,
                margin: 0,
                color: 'var(--text-primary)',
              }}
              >
                {selected.investigation_report}
              </pre>
            </>
          )}
        </div>
      )}
    </div>
  )
}
