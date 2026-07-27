import { useEffect, useState } from 'react'
import client from '../../api/client'

export default function CveFeed({ limit = 8, compact = false }) {
  const [cves, setCves] = useState([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)

  async function load() {
    try {
      const { data } = await client.get(`/cti/cves?limit=${limit}`)
      setCves(data || [])
    } catch {
      setCves([])
    } finally {
      setLoading(false)
    }
  }

  async function collect() {
    setRefreshing(true)
    try {
      await client.post('/cti/collect')
      await load()
    } finally {
      setRefreshing(false)
    }
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 60000)
    return () => clearInterval(id)
  }, [limit])

  return (
    <div className="card fade-in" style={{ height: compact ? 'auto' : '100%' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
        <div className="section-title" style={{ margin: 0 }}>CVE récentes</div>
        <button className="btn-ghost" onClick={collect} disabled={refreshing} style={{ padding: '6px 10px', fontSize: 11 }}>
          {refreshing ? 'Collecte…' : 'Actualiser'}
        </button>
      </div>

      {loading && <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Chargement NVD…</div>}
      {!loading && !cves.length && (
        <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
          Aucune CVE — cliquez sur Actualiser pour collecter depuis NVD.
        </div>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: compact ? 320 : 420, overflowY: 'auto' }}>
        {cves.map((c) => (
          <div
            key={c.id}
            style={{
              padding: '10px 12px',
              borderRadius: 10,
              background: 'rgba(8,9,14,0.45)',
              border: '1px solid var(--border)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 4 }}>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--accent-bright)' }}>
                {c.cve_id}
              </span>
              <span className={`severity-${c.severity}`} style={{ fontSize: 10, textTransform: 'uppercase', fontFamily: 'var(--font-mono)' }}>
                {c.severity}
              </span>
            </div>
            <div style={{ fontSize: 13, lineHeight: 1.4 }}>
              {(c.description || c.title || '').slice(0, 140)}
              {(c.description || '').length > 140 ? '…' : ''}
            </div>
            <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 6, fontFamily: 'var(--font-mono)' }}>
              {c.source} · {c.collected_at ? new Date(c.collected_at).toLocaleString('fr-FR') : '—'}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
