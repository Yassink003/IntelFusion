import { useEffect, useState } from 'react'
import client from '../api/client'

const TABS = [
  { id: 'search', label: 'Web (Tavily)' },
  { id: 'username', label: 'Sherlock' },
  { id: 'image', label: 'Reverse image' },
  { id: 'darkweb', label: 'Dark web*' },
]

export default function OsintPage() {
  const [tab, setTab] = useState('search')
  const [legal, setLegal] = useState('')
  const [query, setQuery] = useState('')
  const [username, setUsername] = useState('')
  const [imageUrl, setImageUrl] = useState('')
  const [darkQuery, setDarkQuery] = useState('')
  const [ack, setAck] = useState(false)
  const [results, setResults] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    client.get('/osint/legal').then((r) => setLegal(r.data.notice)).catch(() => {})
  }, [])

  async function run(e) {
    e.preventDefault()
    setLoading(true)
    setError('')
    setResults(null)
    try {
      if (tab === 'search') {
        const { data } = await client.post('/osint/search', { query })
        setResults({ type: 'search', data })
      } else if (tab === 'username') {
        const { data } = await client.post('/osint/username', { username })
        setResults({ type: 'username', data })
      } else if (tab === 'image') {
        const { data } = await client.post('/osint/reverse-image', { image_url: imageUrl || null, filename: imageUrl || 'upload' })
        setResults({ type: 'image', data })
      } else if (tab === 'darkweb') {
        const { data } = await client.post('/osint/darkweb', { query: darkQuery, acknowledge_legal: ack })
        setResults({ type: 'darkweb', data })
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Erreur OSINT')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 16, maxWidth: 960 }}>
      <div className="card" style={{ borderColor: 'var(--border-strong)' }}>
        <div className="section-title">Cadre légal</div>
        <p style={{ fontSize: 12, color: 'var(--text-secondary)', margin: 0, lineHeight: 1.5 }}>
          {legal || 'Outils réservés à la défense et investigations légitimes.'}
        </p>
      </div>

      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {TABS.map((t) => (
          <button
            key={t.id}
            className={tab === t.id ? 'btn' : 'btn-ghost'}
            style={{ boxShadow: tab === t.id ? undefined : 'none' }}
            onClick={() => { setTab(t.id); setResults(null); setError('') }}
          >
            {t.label}
          </button>
        ))}
      </div>

      <form onSubmit={run} className="card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {tab === 'search' && (
          <input placeholder="Requête OSINT web…" value={query} onChange={(e) => setQuery(e.target.value)} required />
        )}
        {tab === 'username' && (
          <input placeholder="@username" value={username} onChange={(e) => setUsername(e.target.value)} required />
        )}
        {tab === 'image' && (
          <input placeholder="URL image (mode guidé légal)" value={imageUrl} onChange={(e) => setImageUrl(e.target.value)} />
        )}
        {tab === 'darkweb' && (
          <>
            <input placeholder="Mot-clé (simulation éducative)" value={darkQuery} onChange={(e) => setDarkQuery(e.target.value)} required />
            <label style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'flex', gap: 8, alignItems: 'center' }}>
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
              J'accepte le cadre légal — résultats simulés uniquement
            </label>
          </>
        )}
        <button className="btn" type="submit" disabled={loading} style={{ alignSelf: 'flex-start' }}>
          {loading ? '…' : 'Lancer'}
        </button>
        {error && <p style={{ color: 'var(--critical)', fontSize: 13 }}>{typeof error === 'string' ? error : JSON.stringify(error)}</p>}
      </form>

      {results?.type === 'search' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {(results.data.results || []).map((r, i) => (
            <a key={i} href={r.url || '#'} target="_blank" rel="noreferrer" className="card" style={{ display: 'block' }}>
              <div style={{ fontWeight: 600, fontSize: 14 }}>{r.title}</div>
              <div style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 6 }}>{r.snippet}</div>
            </a>
          ))}
        </div>
      )}

      {results?.type === 'username' && (
        <div className="card">
          <div className="section-title">
            {results.data.username} — {results.data.found_count} profil(s) trouvé(s)
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 8 }}>
            {(results.data.results || []).map((r) => (
              <a key={r.site} href={r.url} target="_blank" rel="noreferrer" style={{
                padding: 10, borderRadius: 10, border: '1px solid var(--border)',
                color: r.status === 'found' ? 'var(--teal)' : 'var(--text-muted)', fontSize: 13,
              }}>
                <strong>{r.site}</strong>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>{r.status}</div>
              </a>
            ))}
          </div>
        </div>
      )}

      {results?.type === 'image' && (
        <div className="card">
          <div className="section-title">Reverse image (guidé)</div>
          <p style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{results.data.note}</p>
          <ul style={{ margin: 0, paddingLeft: 18, color: 'var(--text-secondary)', fontSize: 13 }}>
            {(results.data.suggestions || []).map((s) => <li key={s}>{s}</li>)}
          </ul>
        </div>
      )}

      {results?.type === 'darkweb' && (
        <div className="card">
          <div className="section-title">Monitoring simulé — {results.data.mode}</div>
          {(results.data.mentions || []).map((m, i) => (
            <div key={i} style={{ padding: '10px 0', borderBottom: '1px solid var(--border)' }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{m.title}</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{m.snippet}</div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>{m.forum} · {m.severity}</div>
            </div>
          ))}
          <p style={{ fontSize: 12, color: 'var(--warning)', marginBottom: 0 }}>{results.data.recommendation}</p>
        </div>
      )}
    </div>
  )
}
