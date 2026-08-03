import { useEffect, useMemo, useRef, useState } from 'react'
import client from '../api/client'

const COLORS = {
  threat: '#5b8def',
  cve: '#e0524a',
  fraud: '#e8914a',
  campaign: '#ffb06a',
  url: '#3dbaa0',
  domain: '#3dbaa0',
  ioc: '#9a948a',
  feed: '#6fae5c',
  phone: '#e0a33f',
}

function layoutNodes(nodes, width, height) {
  const byType = {}
  nodes.forEach((n) => {
    byType[n.type] = byType[n.type] || []
    byType[n.type].push(n)
  })
  const types = Object.keys(byType)
  const cx = width / 2
  const cy = height / 2
  const placed = {}

  types.forEach((type, ti) => {
    const ring = 90 + ti * 55
    const list = byType[type]
    list.forEach((n, i) => {
      const a = (i / Math.max(list.length, 1)) * Math.PI * 2 + ti * 0.35
      placed[n.id] = {
        ...n,
        x: cx + Math.cos(a) * ring,
        y: cy + Math.sin(a) * ring,
      }
    })
  })
  return placed
}

export default function KnowledgeGraphPage() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState(null)
  const svgRef = useRef(null)
  const [size, setSize] = useState({ w: 900, h: 520 })

  useEffect(() => {
    client
      .get('/knowledge/graph')
      .then((r) => setData(r.data))
      .catch(() => setError('Impossible de charger le graphe.'))
  }, [])

  useEffect(() => {
    const el = svgRef.current?.parentElement
    if (!el) return
    const ro = new ResizeObserver(() => {
      setSize({ w: el.clientWidth, h: Math.max(480, el.clientHeight) })
    })
    ro.observe(el)
    setSize({ w: el.clientWidth || 900, h: Math.max(480, el.clientHeight || 520) })
    return () => ro.disconnect()
  }, [data])

  const positions = useMemo(() => {
    if (!data?.nodes?.length) return {}
    return layoutNodes(data.nodes, size.w, size.h)
  }, [data, size])

  if (error) return <div className="card">{error}</div>
  if (!data) return <div className="card">Construction du graphe…</div>

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, height: '100%' }}>
      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        {[
          ['Nœuds', data.stats?.nodes],
          ['Arêtes', data.stats?.edges],
          ['Threats', data.stats?.threats],
          ['Fraudes', data.stats?.frauds],
        ].map(([label, value]) => (
          <div key={label} className="card" style={{ padding: '10px 14px', minWidth: 100 }}>
            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{label}</div>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 20 }}>{value ?? 0}</div>
          </div>
        ))}
      </div>

      <div className="card" style={{ flex: 1, minHeight: 480, padding: 0, position: 'relative', overflow: 'hidden' }}>
        <svg ref={svgRef} width={size.w} height={size.h} style={{ display: 'block' }}>
          {(data.edges || []).map((e, i) => {
            const a = positions[e.source]
            const b = positions[e.target]
            if (!a || !b) return null
            return (
              <line
                key={i}
                x1={a.x}
                y1={a.y}
                x2={b.x}
                y2={b.y}
                stroke="rgba(255,255,255,0.12)"
                strokeWidth={e.relation === 'shares_ioc' ? 1.6 : 1}
                strokeDasharray={e.relation === 'shares_ioc' ? '4 3' : undefined}
              />
            )
          })}
          {Object.values(positions).map((n) => (
            <g key={n.id} onClick={() => setSelected(n)} style={{ cursor: 'pointer' }}>
              <circle
                cx={n.x}
                cy={n.y}
                r={selected?.id === n.id ? 9 : 6}
                fill={COLORS[n.type] || '#9a948a'}
                opacity={0.95}
              />
              <text
                x={n.x + 10}
                y={n.y + 3}
                fill="var(--text-secondary)"
                fontSize="10"
                fontFamily="var(--font-mono)"
              >
                {n.label.length > 22 ? `${n.label.slice(0, 20)}…` : n.label}
              </text>
            </g>
          ))}
        </svg>

        {selected && (
          <div
            className="glass"
            style={{
              position: 'absolute',
              right: 14,
              top: 14,
              width: 260,
              padding: 14,
              borderRadius: 14,
            }}
          >
            <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 4 }}>{selected.type}</div>
            <div style={{ fontWeight: 600, marginBottom: 8 }}>{selected.label}</div>
            <pre style={{ margin: 0, fontSize: 11, color: 'var(--text-secondary)', whiteSpace: 'pre-wrap' }}>
              {JSON.stringify(selected.meta || {}, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  )
}
