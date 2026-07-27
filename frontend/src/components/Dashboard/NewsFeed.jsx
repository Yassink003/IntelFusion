import { useEffect, useState } from 'react'
import client from '../../api/client'

export default function NewsFeed({ limit = 10 }) {
  const [articles, setArticles] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    client.get(`/news?limit=${limit}`)
      .then((res) => setArticles(res.data.articles || []))
      .catch(() => setArticles([]))
      .finally(() => setLoading(false))
  }, [limit])

  return (
    <div className="card fade-in">
      <div className="section-title">Actualités sécurité</div>
      {loading && <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Chargement des flux…</div>}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10, maxHeight: 420, overflowY: 'auto' }}>
        {articles.map((a) => (
          <a
            key={a.id}
            href={a.link || '#'}
            target="_blank"
            rel="noreferrer"
            style={{
              display: 'block',
              padding: '12px 12px',
              borderRadius: 10,
              background: 'rgba(8,9,14,0.4)',
              border: '1px solid var(--border)',
              transition: 'border-color 0.15s ease',
            }}
            onMouseEnter={(e) => { e.currentTarget.style.borderColor = 'var(--border-strong)' }}
            onMouseLeave={(e) => { e.currentTarget.style.borderColor = 'var(--border)' }}
          >
            <div style={{ fontSize: 13, fontWeight: 500, lineHeight: 1.4, marginBottom: 6 }}>{a.title}</div>
            {a.summary && (
              <div
                style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.45 }}
                dangerouslySetInnerHTML={{ __html: a.summary.replace(/<[^>]+>/g, '').slice(0, 160) }}
              />
            )}
            <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 8, fontFamily: 'var(--font-mono)' }}>
              {a.source} · {a.published_at ? new Date(a.published_at).toLocaleDateString('fr-FR') : ''}
            </div>
          </a>
        ))}
      </div>
    </div>
  )
}
