import { SEVERITY_COLOR, TYPE_LABELS } from '../utils/severity'

export default function MapTooltip({ event, x = 0, y = 0 }) {
  if (!event) return null
  return (
    <div className="tm-tooltip glass-panel" style={{ left: x, top: y }} role="tooltip">
      <div className="tm-tooltip-title">{event.title}</div>
      <div className="tm-muted">
        {event.cve || TYPE_LABELS[event.type]} · {event.country_name || event.country}
      </div>
      <div className="tm-tooltip-meta">
        <span style={{ color: SEVERITY_COLOR[event.severity] }}>{event.severity}</span>
        <span>{event.source}</span>
        <span>{event.timestamp ? new Date(event.timestamp).toLocaleString() : ''}</span>
      </div>
    </div>
  )
}
