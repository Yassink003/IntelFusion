import { useEffect, useMemo, useState } from 'react'
import client from '../../api/client'

const FALLBACK = [
  { id: 1, label: 'Paris', x: 48, y: 28, severity: 'high' },
  { id: 2, label: 'New York', x: 24, y: 32, severity: 'critical' },
  { id: 3, label: 'Londres', x: 46, y: 26, severity: 'medium' },
  { id: 4, label: 'Francfort', x: 50, y: 27, severity: 'high' },
  { id: 5, label: 'Singapour', x: 76, y: 58, severity: 'medium' },
  { id: 6, label: 'Sydney', x: 88, y: 72, severity: 'low' },
]

const SEVERITY_COLOR = {
  critical: '#e0524a',
  high: '#e8914a',
  medium: '#e0a33f',
  low: '#6fae5c',
  unknown: '#5e5a54',
}

function project(lat, lng) {
  const x = ((lng + 180) / 360) * 100
  const y = ((90 - lat) / 180) * 60
  return { x: Math.min(96, Math.max(4, x)), y: Math.min(56, Math.max(4, y)) }
}

export default function ThreatMap() {
  const [nodes, setNodes] = useState(FALLBACK)
  const [tick, setTick] = useState(0)
  const [hover, setHover] = useState(null)

  useEffect(() => {
    client.get('/dashboard/charts').then((res) => {
      const raw = res.data?.map_nodes || []
      if (!raw.length) return
      setNodes(raw.map((n, i) => {
        const proj = n.lat != null ? project(n.lat, n.lng) : { x: n.x ?? 50, y: n.y ?? 30 }
        return {
          id: n.id || i,
          label: n.label,
          title: n.title,
          severity: n.severity || 'medium',
          ...proj,
        }
      }))
    }).catch(() => {})
  }, [])

  useEffect(() => {
    const id = setInterval(() => setTick((t) => t + 1), 1800)
    return () => clearInterval(id)
  }, [])

  const arcs = useMemo(() => {
    if (nodes.length < 2) return []
    const pairs = []
    for (let i = 0; i < Math.min(nodes.length - 1, 8); i++) {
      pairs.push([i, (i + 2) % nodes.length])
    }
    return pairs
  }, [nodes])

  return (
    <div className="card fade-in" style={{ position: 'relative', padding: 0, overflow: 'hidden', minHeight: 320 }}>
      <div style={{ position: 'absolute', top: 16, left: 18, zIndex: 2 }}>
        <div className="section-title" style={{ marginBottom: 4 }}>Carte des menaces</div>
        <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Corrélation géo · nœuds CTI</div>
      </div>

      <svg viewBox="0 0 100 60" style={{ width: '100%', height: 340, display: 'block' }}>
        <defs>
          <radialGradient id="mapGlow" cx="70%" cy="20%" r="50%">
            <stop offset="0%" stopColor="rgba(232,145,74,0.18)" />
            <stop offset="100%" stopColor="rgba(7,8,11,0)" />
          </radialGradient>
          <pattern id="dots" width="2.5" height="2.5" patternUnits="userSpaceOnUse">
            <circle cx="0.4" cy="0.4" r="0.22" fill="rgba(255,255,255,0.07)" />
          </pattern>
        </defs>
        <rect width="100" height="60" fill="url(#mapGlow)" />
        <rect width="100" height="60" fill="url(#dots)" />

        {arcs.map(([a, b], i) => {
          const p1 = nodes[a]
          const p2 = nodes[b]
          if (!p1 || !p2) return null
          const midX = (p1.x + p2.x) / 2
          const midY = Math.min(p1.y, p2.y) - 8 - (i % 3)
          return (
            <path
              key={i}
              d={`M ${p1.x} ${p1.y} Q ${midX} ${midY} ${p2.x} ${p2.y}`}
              fill="none"
              stroke="rgba(232,145,74,0.35)"
              strokeWidth="0.18"
              strokeDasharray={tick % 2 === 0 ? '1 0.6' : '0.8 0.8'}
              style={{ transition: 'stroke-dasharray 1s ease' }}
            />
          )
        })}

        {nodes.map((p) => (
          <g
            key={p.id}
            onMouseEnter={() => setHover(p)}
            onMouseLeave={() => setHover(null)}
            style={{ cursor: 'pointer' }}
          >
            <circle
              cx={p.x}
              cy={p.y}
              r={tick % 2 === 0 ? 1.8 : 1.3}
              fill={SEVERITY_COLOR[p.severity]}
              opacity="0.3"
            />
            <circle cx={p.x} cy={p.y} r="0.7" fill={SEVERITY_COLOR[p.severity]} />
          </g>
        ))}
      </svg>

      {hover && (
        <div style={{
          position: 'absolute', top: 56, right: 18, background: 'var(--bg-panel-solid)',
          border: '1px solid var(--border)', borderRadius: 10, padding: '10px 12px', maxWidth: 220, zIndex: 3,
        }}>
          <div style={{ fontSize: 13, fontWeight: 600 }}>{hover.label}</div>
          <div style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 4 }}>{hover.title || hover.severity}</div>
        </div>
      )}

      <div style={{ position: 'absolute', bottom: 14, left: 14, display: 'flex', gap: 12 }}>
        {Object.entries(SEVERITY_COLOR).filter(([k]) => k !== 'unknown').map(([label, color]) => (
          <div key={label} style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 11, color: 'var(--text-secondary)' }}>
            <span style={{ width: 6, height: 6, borderRadius: 3, background: color }} />
            {label}
          </div>
        ))}
      </div>
    </div>
  )
}
