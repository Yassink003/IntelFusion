import { useState } from 'react'
import client from '../api/client'

export default function ReversePage() {
  const [file, setFile] = useState(null)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  async function analyze(e) {
    e.preventDefault()
    if (!file) return
    setLoading(true)
    setError('')
    setResult(null)
    const form = new FormData()
    form.append('file', file)
    try {
      const { data } = await client.post('/reverse/analyze', form, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })
      setResult(data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Analyse impossible.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="fade-in" style={{ maxWidth: 720, display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="section-title">Reverse engineering</div>
        <p style={{ fontSize: 13, color: 'var(--text-secondary)', marginTop: 0 }}>
          Uploadez un binaire ou un script pour un scan YARA / heuristiques.
        </p>
        <form onSubmit={analyze} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <input type="file" onChange={(e) => setFile(e.target.files?.[0] || null)} />
          <button className="btn" type="submit" disabled={!file || loading} style={{ alignSelf: 'flex-start' }}>
            {loading ? 'Analyse…' : 'Analyser'}
          </button>
        </form>
        {error && <p style={{ color: 'var(--critical)', fontSize: 13 }}>{error}</p>}
      </div>

      {result && (
        <div className="card">
          <div className="section-title">Résultat</div>
          <pre style={{
            margin: 0,
            fontFamily: 'var(--font-mono)',
            fontSize: 12,
            whiteSpace: 'pre-wrap',
            color: 'var(--text-secondary)',
            lineHeight: 1.5,
          }}>
            {JSON.stringify(result, null, 2)}
          </pre>
        </div>
      )}
    </div>
  )
}
