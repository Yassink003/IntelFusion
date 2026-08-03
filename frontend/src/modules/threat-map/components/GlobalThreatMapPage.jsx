import { useState } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useThreatSocket } from '../hooks/useThreatSocket'
import StatsBar from './StatsBar'
import FiltersBar from './FiltersBar'
import MapCanvas from './MapCanvas'
import Timeline from './Timeline'
import DetailsPanel from './DetailsPanel'
import MapTooltip from './MapTooltip'
import '../styles/threat-map.css'

const queryClient = new QueryClient({
  defaultOptions: { queries: { refetchOnWindowFocus: false, staleTime: 10_000 } },
})

function CommandCenterInner() {
  const { error } = useThreatSocket({ enabled: true })
  const [hover, setHover] = useState(null)
  const [tipPos, setTipPos] = useState({ x: 24, y: 24 })

  return (
    <div
      className="tm-command fade-in"
      onMouseMove={(e) => {
        const rect = e.currentTarget.getBoundingClientRect()
        setTipPos({ x: e.clientX - rect.left + 16, y: e.clientY - rect.top + 16 })
      }}
    >
      <div className="tm-command-banner">
        <div>
          <div className="tm-banner-title">Global Cyber Threat Map</div>
          <div className="tm-muted">Cyber Command Center · live CTI geointelligence</div>
        </div>
        {error && <div className="tm-error">{error}</div>}
      </div>

      <StatsBar />
      <FiltersBar />

      <div className="tm-main-stage">
        <div className="tm-map-shell glass-panel">
          <MapCanvas onHover={setHover} />
          <MapTooltip event={hover} x={tipPos.x} y={tipPos.y} />
          <div className="tm-map-legend">
            <span><i style={{ background: '#e0524a' }} /> Critical</span>
            <span><i style={{ background: '#e8914a' }} /> High</span>
            <span><i style={{ background: '#e0a33f' }} /> Medium</span>
            <span><i style={{ background: '#5b8def' }} /> Low</span>
            <span className="tm-muted">Heatmap = targeted countries</span>
          </div>
        </div>
        <DetailsPanel />
      </div>

      <Timeline />
    </div>
  )
}

export default function GlobalThreatMapPage() {
  return (
    <QueryClientProvider client={queryClient}>
      <CommandCenterInner />
    </QueryClientProvider>
  )
}
