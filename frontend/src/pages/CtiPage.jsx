import { useState } from 'react'
import client from '../api/client'
import CveFeed from '../components/Dashboard/CveFeed.jsx'
import NewsFeed from '../components/Dashboard/NewsFeed.jsx'

export default function CtiPage() {
  const [status, setStatus] = useState('')

  async function collect() {
    setStatus('Collecte NVD en cours…')
    try {
      const { data } = await client.post('/cti/collect')
      setStatus(`Collecté ${data.fetched} · créés ${data.created}`)
    } catch {
      setStatus('Échec de la collecte')
    }
  }

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
        <div>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Centre Threat Intelligence</div>
          <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
            Agrégation NVD / MISP / OTX — CVE et indicateurs corrélés.
          </div>
          {status && <div style={{ fontSize: 12, color: 'var(--teal)', marginTop: 8, fontFamily: 'var(--font-mono)' }}>{status}</div>}
        </div>
        <button className="btn" onClick={collect}>Lancer une collecte</button>
      </div>
      <div className="grid-2">
        <CveFeed limit={20} />
        <NewsFeed limit={12} />
      </div>
    </div>
  )
}
