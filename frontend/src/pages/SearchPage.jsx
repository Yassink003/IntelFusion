import { useState } from 'react'
import client from '../api/client'

export default function SearchPage({ onNavigate }) {
  const [q, setQ] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)

  async function run(e) {
    e?.preventDefault()
    if (q.trim().length < 2) return
    setLoading(true)
    try {
      const { data } = await client.get('/knowledge/search', { params: { q: q.trim() } })
      setResult(data)
    } catch {
      setResult({ threats: [], frauds: [], campaigns: [], error: true })
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <form onSubmit={run} className="card" style={{ display: 'flex', gap: 10 }}>
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="CVE, domaine, type de fraude, IOC…"
          style={{ flex: 1 }}
        />
        <button className="btn" type="submit" disabled={loading}>
          {loading ? '…' : 'Rechercher'}
        </button>
      </form>

      {result?.error && <div className="card">Recherche indisponible.</div>}

      {result && !result.error && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 14 }}>
          <ResultCol
            title="Threat Intelligence"
            items={result.threats}
            render={(t) => (
              <button key={t.id} className="btn-ghost" style={{ textAlign: 'left', width: '100%' }} onClick={() => onNavigate?.('cti')}>
                <div style={{ fontWeight: 600 }}>{t.cve_id || t.title}</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{t.severity} · {t.source}</div>
              </button>
            )}
          />
          <ResultCol
            title="Fraud Intelligence"
            items={result.frauds}
            render={(f) => (
              <button key={f.id} className="btn-ghost" style={{ textAlign: 'left', width: '100%' }} onClick={() => onNavigate?.('cases')}>
                <div style={{ fontWeight: 600 }}>{f.fraud_type}</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{f.severity} · score {f.risk_score}</div>
                <div style={{ fontSize: 12, marginTop: 4 }}>{f.snippet}</div>
              </button>
            )}
          />
          <ResultCol
            title="Campagnes"
            items={result.campaigns}
            render={(c) => (
              <button key={c.id} className="btn-ghost" style={{ textAlign: 'left', width: '100%' }} onClick={() => onNavigate?.('cfi')}>
                <div style={{ fontWeight: 600 }}>{c.name}</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{c.fraud_type} · {c.report_count} reports</div>
              </button>
            )}
          />
        </div>
      )}
    </div>
  )
}

function ResultCol({ title, items, render }) {
  return (
    <div className="card">
      <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 10 }}>{title}</div>
      {!items?.length ? (
        <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Aucun résultat</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>{items.map(render)}</div>
      )}
    </div>
  )
}
