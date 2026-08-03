import { useMemo, useState } from 'react'
import {
  ComposableMap,
  Geographies,
  Geography,
  Marker,
  Line,
  ZoomableGroup,
} from 'react-simple-maps'
import { motion, useReducedMotion } from 'framer-motion'
import { clusterEvents } from '../utils/clustering'
import { SEVERITY_COLOR, pulseRadius } from '../utils/severity'
import { selectEvent, getFilteredEvents } from '../store/threatMapStore'
import { useThreatMapStore } from '../hooks/useThreatSocket'


const GEO_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json'

// ISO numeric (topojson) → ISO2 approx for heatmap tint
const ISO_NUM_TO_A2 = {
  840: 'US', 156: 'CN', 643: 'RU', 826: 'GB', 250: 'FR', 276: 'DE', 392: 'JP',
  410: 'KR', 76: 'BR', 36: 'AU', 124: 'CA', 504: 'MA', 356: 'IN', 364: 'IR',
  408: 'KP', 804: 'UA', 376: 'IL', 528: 'NL', 380: 'IT', 724: 'ES', 792: 'TR',
  702: 'SG', 784: 'AE', 710: 'ZA', 566: 'NG', 484: 'MX', 158: 'TW', 344: 'HK',
}

function countryIntensity(heatmap, a2) {
  const row = heatmap.find((c) => c.country === a2)
  return row?.intensity || 0
}

function PulseMarker({ event, onSelect, reduced }) {
  const color = SEVERITY_COLOR[event.severity] || SEVERITY_COLOR.medium
  const r = pulseRadius(event) * 0.35
  return (
    <Marker coordinates={[event.longitude, event.latitude]} onClick={() => onSelect(event.id)}>
      <g style={{ cursor: 'pointer' }}>
        {!reduced && (
          <motion.circle
            r={r}
            fill={color}
            opacity={0.35}
            initial={{ r: r * 0.4, opacity: 0.55 }}
            animate={{ r: r * 2.4, opacity: 0 }}
            transition={{ duration: 2.4, repeat: Infinity, ease: 'easeOut' }}
          />
        )}
        <motion.circle
          r={2.2}
          fill={color}
          stroke="rgba(255,255,255,0.35)"
          strokeWidth={0.4}
          initial={{ scale: 0, opacity: 0 }}
          animate={{ scale: 1, opacity: 1 }}
          transition={{ duration: 0.45 }}
          filter="url(#glow)"
        />
      </g>
    </Marker>
  )
}

export default function MapCanvas({ onHover }) {
  const store = useThreatMapStore()
  const reduced = useReducedMotion() || store.reducedMotion
  const [zoom, setZoom] = useState(1)
  const [position, setPosition] = useState({ coordinates: [10, 12], zoom: 1 })
  const frameEvents = useMemo(() => {
    const all = getFilteredEvents()
    // Replay: slice by cursor
    if (store.replay.active) {
      return all.slice(0, Math.max(1, store.replay.cursor))
    }
    // Virtualisation visuelle: garder les 400 plus récents + critical/high
    const hot = all.filter((e) => e.severity === 'critical' || e.severity === 'high').slice(-180)
    const rest = all.slice(-220)
    const map = new Map()
    ;[...hot, ...rest].forEach((e) => map.set(e.id, e))
    return [...map.values()]
  }, [store.events, store.filters, store.replay])

  const clusters = useMemo(
    () => clusterEvents(frameEvents, zoom > 2 ? 2 : zoom > 1.4 ? 3 : 5, zoom),
    [frameEvents, zoom],
  )

  const arcs = useMemo(() => {
    return frameEvents
      .filter((e) => e.source_lat != null && e.dest_lat != null)
      .slice(-45)
  }, [frameEvents])

  const heat = store.heatmap || []

  return (
    <div className="tm-map-root">
      <ComposableMap
        projection="geoEqualEarth"
        projectionConfig={{ scale: 165, center: [10, 8] }}
        width={980}
        height={460}
        style={{ width: '100%', height: '100%' }}
      >
        <defs>
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.2" result="coloredBlur" />
            <feMerge>
              <feMergeNode in="coloredBlur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <radialGradient id="ocean" cx="50%" cy="40%" r="70%">
            <stop offset="0%" stopColor="#0b1c33" />
            <stop offset="100%" stopColor="#050a12" />
          </radialGradient>
        </defs>

        <ZoomableGroup
          zoom={position.zoom}
          center={position.coordinates}
          onMoveEnd={(pos) => {
            setPosition(pos)
            setZoom(pos.zoom)
          }}
          filterZoom={0.6}
        >
          <rect x={-600} y={-400} width={1600} height={1000} fill="url(#ocean)" />
          <Geographies geography={GEO_URL}>
            {({ geographies }) =>
              geographies.map((geo) => {
                const a2 = ISO_NUM_TO_A2[geo.id] || ISO_NUM_TO_A2[String(geo.id)]
                const intensity = a2 ? countryIntensity(heat, a2) : 0
                const fill = intensity > 0.55
                  ? `rgba(224,82,74,${0.25 + intensity * 0.45})`
                  : intensity > 0.25
                    ? `rgba(232,145,74,${0.12 + intensity * 0.3})`
                    : '#1a2330'
                return (
                  <Geography
                    key={geo.rsmKey}
                    geography={geo}
                    fill={fill}
                    stroke="rgba(120,140,170,0.25)"
                    strokeWidth={0.35}
                    style={{
                      default: { outline: 'none', transition: 'fill 0.8s ease' },
                      hover: { outline: 'none', fill: '#2a3a4f' },
                      pressed: { outline: 'none' },
                    }}
                  />
                )
              })
            }
          </Geographies>

          {arcs.map((e) => {
            const from = [e.source_lng, e.source_lat]
            const to = [e.dest_lng ?? e.longitude, e.dest_lat ?? e.latitude]
            const color = SEVERITY_COLOR[e.severity] || SEVERITY_COLOR.medium
            return (
              <g key={`arc-${e.id}`}>
                <Line
                  from={from}
                  to={to}
                  stroke={color}
                  strokeWidth={0.7}
                  strokeLinecap="round"
                  strokeOpacity={0.45}
                  curve={0.35}
                />
              </g>
            )
          })}

          {clusters.map((c) => {
            if (c.count === 1 || zoom > 2.2) {
              const ev = c.events[c.events.length - 1]
              return (
                <g
                  key={c.id}
                  onMouseEnter={() => onHover?.(ev)}
                  onMouseLeave={() => onHover?.(null)}
                >
                  <PulseMarker
                    event={ev}
                    onSelect={selectEvent}
                    reduced={reduced}
                  />
                </g>
              )
            }
            const color = SEVERITY_COLOR[c.severity] || SEVERITY_COLOR.medium
            return (
              <Marker key={c.id} coordinates={[c.lng, c.lat]} onClick={() => selectEvent(c.events[0].id)}>
                <g style={{ cursor: 'pointer' }} onMouseEnter={() => onHover?.(c.events[0])} onMouseLeave={() => onHover?.(null)}>
                  <circle r={7 + Math.min(10, c.count / 3)} fill={color} opacity={0.2} />
                  <circle r={6} fill="rgba(10,14,22,0.85)" stroke={color} strokeWidth={1.2} />
                  <text
                    textAnchor="middle"
                    y={3.2}
                    style={{ fontSize: 6, fill: '#f4efe8', fontFamily: 'IBM Plex Mono, monospace', fontWeight: 600 }}
                  >
                    {c.count}
                  </text>
                </g>
              </Marker>
            )
          })}
        </ZoomableGroup>
      </ComposableMap>
    </div>
  )
}
