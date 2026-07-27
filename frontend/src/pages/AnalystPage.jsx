import { useEffect, useState } from 'react'
import client from '../api/client'

export default function AnalystPage() {
  const [meta, setMeta] = useState({ sources: [], severities: [], assets: [], stix_types: [] })
  const [filters, setFilters] = useState({ severity: '', source: '', asset: '', stix: '', q: '' })
  const [events, setEvents] = useState([])
  const [watchlist, setWatchlist] = useState([])
  const [watchValue, setWatchValue] = useState('')
  const [watchAsset, setWatchAsset] = useState('')
  const [tagDraft, setTagDraft] = useState({})

  async function loadEvents() {
    const params = new URLSearchParams({ limit: '80' })
    Object.entries(filters).forEach(([k, v]) => { if (v) params.set(k, v) })
    const { data } = await client.get(`/cti/events?${params}`)
    setEvents(data || [])
  }

  async function loadWatch() {
    const { data } = await client.get('/watchlist')
    setWatchlist(data || [])
  }

  useEffect(() => {
    client.get('/cti/filters/meta').then((r) => setMeta(r.data)).catch(() => {})
    loadWatch()
  }, [])

  useEffect(() => { loadEvents().catch(() => setEvents([])) }, [filters])

  async function addWatch(e) {
    e.preventDefault()
    if (!watchValue.trim()) return
    await client.post('/watchlist', {
      value: watchValue.trim(),
      ioc_type: 'unknown',
      asset: watchAsset || null,
      stix_labels: 'indicator,watchlist',
    })
    setWatchValue('')
    loadWatch()
  }

  async function removeWatch(id) {
    await client.delete(`/watchlist/${id}`)
    loadWatch()
  }

  async function saveTags(id) {
    const draft = tagDraft[id] || {}
    await client.patch(`/cti/events/${id}`, {
      stix_labels: draft.stix_labels,
      asset: draft.asset,
    })
    loadEvents()
  }

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card">
        <div className="section-title">Filtres analyste</div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 10 }}>
          <select value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}>
            <option value="">Sévérité</option>
            {meta.severities.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={filters.source} onChange={(e) => setFilters({ ...filters, source: e.target.value })}>
            <option value="">Source</option>
            {meta.sources.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={filters.asset} onChange={(e) => setFilters({ ...filters, asset: e.target.value })}>
            <option value="">Asset</option>
            {meta.assets.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <select value={filters.stix} onChange={(e) => setFilters({ ...filters, stix: e.target.value })}>
            <option value="">Tag STIX</option>
            {meta.stix_types.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <input placeholder="Recherche…" value={filters.q} onChange={(e) => setFilters({ ...filters, q: e.target.value })} />
        </div>
      </div>

      <div className="grid-2">
        <div className="card" style={{ maxHeight: 520, overflowY: 'auto' }}>
          <div className="section-title">Événements ({events.length})</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {events.map((ev) => (
              <div key={ev.id} style={{ padding: 12, borderRadius: 10, border: '1px solid var(--border)', background: 'rgba(8,9,14,0.4)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>{ev.title}</div>
                  <span className={`severity-${ev.severity}`} style={{ fontSize: 10, fontFamily: 'var(--font-mono)', textTransform: 'uppercase' }}>{ev.severity}</span>
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', margin: '6px 0' }}>
                  {ev.source} · {ev.asset || '—'} · {(ev.stix_labels || []).join(', ') || 'no-stix'}
                </div>
                <div style={{ display: 'flex', gap: 6, marginTop: 8 }}>
                  <input
                    placeholder="STIX csv"
                    style={{ fontSize: 12 }}
                    defaultValue={(ev.stix_labels || []).join(',')}
                    onChange={(e) => setTagDraft((d) => ({ ...d, [ev.id]: { ...d[ev.id], stix_labels: e.target.value } }))}
                  />
                  <input
                    placeholder="asset"
                    style={{ fontSize: 12, maxWidth: 120 }}
                    defaultValue={ev.asset || ''}
                    onChange={(e) => setTagDraft((d) => ({ ...d, [ev.id]: { ...d[ev.id], asset: e.target.value } }))}
                  />
                  <button className="btn-ghost" style={{ fontSize: 11, whiteSpace: 'nowrap' }} onClick={() => saveTags(ev.id)}>Tag</button>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <div className="section-title">Watchlist</div>
          <form onSubmit={addWatch} style={{ display: 'flex', gap: 8, marginBottom: 14 }}>
            <input placeholder="IOC / domaine / IP" value={watchValue} onChange={(e) => setWatchValue(e.target.value)} />
            <input placeholder="Asset" style={{ maxWidth: 120 }} value={watchAsset} onChange={(e) => setWatchAsset(e.target.value)} />
            <button className="btn" type="submit">+</button>
          </form>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 400, overflowY: 'auto' }}>
            {watchlist.map((w) => (
              <div key={w.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 12px', borderRadius: 10, border: '1px solid var(--border)' }}>
                <div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--accent-bright)' }}>{w.value}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{w.asset || '—'} · {(w.stix_labels || []).join(', ')}</div>
                </div>
                <button className="btn-ghost" style={{ fontSize: 11 }} onClick={() => removeWatch(w.id)}>Retirer</button>
              </div>
            ))}
            {!watchlist.length && <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Aucun IOC suivi.</div>}
          </div>
        </div>
      </div>
    </div>
  )
}
