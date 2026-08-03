import { useEffect, useMemo, useRef } from 'react'
import { SEVERITY_COLOR, TYPE_LABELS } from '../utils/severity'
import { getFilteredEvents, selectEvent, setReplay } from '../store/threatMapStore'
import { useThreatMapStore } from '../hooks/useThreatSocket'

export default function Timeline() {
  const store = useThreatMapStore()
  const listRef = useRef(null)
  const events = useMemo(() => getFilteredEvents().slice(-120).reverse(), [store.events, store.filters])

  useEffect(() => {
    if (!store.replay.active) return undefined
    const id = setInterval(() => {
      const all = getFilteredEvents()
      const next = Math.min(all.length, store.replay.cursor + store.replay.speed)
      if (next >= all.length) {
        setReplay({ active: false, cursor: all.length })
        return
      }
      setReplay({ cursor: next })
    }, 200)
    return () => clearInterval(id)
  }, [store.replay.active, store.replay.cursor, store.replay.speed])

  return (
    <div className="tm-timeline glass-panel">
      <div className="tm-timeline-head">
        <div>
          <div className="tm-section">Realtime Timeline</div>
          <div className="tm-muted">24h buffer · click to inspect</div>
        </div>
        <div className="tm-timeline-actions">
          <button
            type="button"
            className={store.replay.active ? 'btn' : 'btn-ghost'}
            onClick={() => setReplay({
              active: !store.replay.active,
              cursor: store.replay.active ? getFilteredEvents().length : 0,
            })}
          >
            {store.replay.active ? 'Stop Replay' : 'Replay 24h'}
          </button>
        </div>
      </div>
      <div className="tm-timeline-list" ref={listRef} tabIndex={0} role="listbox" aria-label="Threat timeline">
        {events.map((e) => (
          <button
            key={e.id}
            type="button"
            className={`tm-tl-item ${store.selectedId === e.id ? 'active' : ''}`}
            onClick={() => selectEvent(e.id)}
            role="option"
            aria-selected={store.selectedId === e.id}
          >
            <span className="tm-tl-dot" style={{ background: SEVERITY_COLOR[e.severity] }} />
            <div className="tm-tl-body">
              <div className="tm-tl-title">{e.title}</div>
              <div className="tm-muted">
                {TYPE_LABELS[e.type] || e.type} · {e.country} · {e.source}
                {e.cve ? ` · ${e.cve}` : ''}
              </div>
            </div>
            <span className="tm-mono tm-tl-time">
              {e.timestamp ? new Date(e.timestamp).toLocaleTimeString() : ''}
            </span>
          </button>
        ))}
        {!events.length && <div className="tm-muted" style={{ padding: 12 }}>En attente d’événements…</div>}
      </div>
    </div>
  )
}
