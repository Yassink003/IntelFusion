import { useState } from 'react'
import client from '../api/client'

export default function EnrichPage() {
  const [ioc, setIoc] = useState('45.33.32.156')
  const [text, setText] = useState('')
  const [result, setResult] = useState(null)
  const [extracted, setExtracted] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function enrich(e) {
    e.preventDefault()
    setLoading(true)
    setError('')
    try {
      const { data } = await client.post('/enrich/ioc', { ioc: ioc.trim() })
      setResult(data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Enrichissement impossible')
    } finally {
      setLoading(false)
    }
  }

  async function extract() {
    const { data } = await client.post('/enrich/extract', { text })
    setExtracted(data.iocs || [])
  }

  async function addToWatch() {
    if (!result) return
    await client.post('/watchlist', {
      value: result.ioc,
      ioc_type: result.type,
      stix_labels: (result.stix?.labels || []).join(','),
      notes: result.recommendation,
    })
    alert('Ajouté à la watchlist')
  }

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="section-title">Corrélation IOC — VT / OTX / MISP</div>
        <form onSubmit={enrich} style={{ display: 'flex', gap: 10 }}>
          <input placeholder="IP, domaine, hash MD5/SHA…" value={ioc} onChange={(e) => setIoc(e.target.value)} />
          <button className="btn" disabled={loading}>{loading ? '…' : 'Enrichir'}</button>
        </form>
        {error && <p style={{ color: 'var(--critical)', fontSize: 13 }}>{error}</p>}
      </div>

      {result && (
        <div className="grid-2">
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 12 }}>
              <div>
                <div style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-bright)', fontSize: 14 }}>{result.ioc}</div>
                <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{result.type}</div>
              </div>
              <div style={{ textAlign: 'right' }}>
                <div className={`severity-${result.severity}`} style={{ fontSize: 22, fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
                  {result.risk_score}
                </div>
                <div style={{ fontSize: 11, textTransform: 'uppercase' }}>{result.severity}</div>
              </div>
            </div>
            <p style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{result.recommendation}</p>
            <div style={{ marginTop: 10, display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {(result.stix?.labels || []).map((l) => (
                <span key={l} className="pill">{l}</span>
              ))}
            </div>
            <pre style={{ marginTop: 12, fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', whiteSpace: 'pre-wrap' }}>
              {result.stix?.pattern}
            </pre>
            <button className="btn" style={{ marginTop: 8 }} onClick={addToWatch}>→ Watchlist</button>
          </div>

          <div className="card">
            <div className="section-title">Sources ({result.source_count})</div>
            {(result.sources || []).map((s, i) => (
              <div key={i} style={{ padding: '10px 0', borderBottom: '1px solid var(--border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <strong style={{ fontSize: 13 }}>{s.source}</strong>
                  <span className={`severity-${s.severity || 'medium'}`} style={{ fontSize: 11 }}>{s.score}/100</span>
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>{s.details}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="card">
        <div className="section-title">Extraction IOC depuis texte</div>
        <textarea rows={4} value={text} onChange={(e) => setText(e.target.value)} placeholder="Collez un rapport, un mail, des logs…" />
        <button className="btn" style={{ marginTop: 10 }} onClick={extract}>Extraire</button>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 12 }}>
          {extracted.map((x) => (
            <button
              key={x.value}
              className="pill"
              style={{ cursor: 'pointer' }}
              onClick={() => setIoc(x.value)}
            >
              {x.type}: {x.value}
            </button>
          ))}
        </div>
      </div>
    </div>
  )
}
