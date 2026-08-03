import { TYPE_LABELS, SEVERITY_COLOR } from '../utils/severity'
import { setFilters, toggleSeverity, toggleType } from '../store/threatMapStore'
import { useThreatMapStore } from '../hooks/useThreatSocket'

const SEVS = ['critical', 'high', 'medium', 'low']
const TYPES = ['cve', 'zero_day', 'apt', 'ransomware', 'malware', 'botnet', 'campaign', 'phishing', 'incident', 'ioc']

export default function FiltersBar() {
  const { filters } = useThreatMapStore()

  return (
    <div className="tm-filters glass-panel">
      <div className="tm-filter-group">
        <span className="tm-filter-label">Severity</span>
        <div className="tm-chips">
          {SEVS.map((s) => {
            const on = filters.severities.includes(s)
            return (
              <button
                key={s}
                type="button"
                className={`tm-chip ${on ? 'on' : ''}`}
                style={{ '--chip': SEVERITY_COLOR[s] }}
                onClick={() => toggleSeverity(s)}
              >
                {s}
              </button>
            )
          })}
        </div>
      </div>
      <div className="tm-filter-group">
        <span className="tm-filter-label">Type</span>
        <div className="tm-chips">
          {TYPES.map((t) => {
            const on = filters.types.includes(t)
            return (
              <button
                key={t}
                type="button"
                className={`tm-chip ${on ? 'on' : ''}`}
                onClick={() => toggleType(t)}
              >
                {TYPE_LABELS[t] || t}
              </button>
            )
          })}
        </div>
        {filters.types.length > 0 && (
          <button type="button" className="tm-chip clear" onClick={() => setFilters({ types: [] })}>
            Clear types
          </button>
        )}
      </div>
    </div>
  )
}
