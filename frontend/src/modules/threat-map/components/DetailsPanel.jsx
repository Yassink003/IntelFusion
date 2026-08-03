import { motion, AnimatePresence } from 'framer-motion'
import { SEVERITY_COLOR, TYPE_LABELS } from '../utils/severity'
import { getSelectedEvent, selectEvent } from '../store/threatMapStore'
import { useThreatMapStore } from '../hooks/useThreatSocket'

export default function DetailsPanel() {
  useThreatMapStore()
  const e = getSelectedEvent()

  return (
    <AnimatePresence>
      {e && (
        <motion.aside
          className="tm-details glass-panel"
          initial={{ x: 40, opacity: 0 }}
          animate={{ x: 0, opacity: 1 }}
          exit={{ x: 40, opacity: 0 }}
          transition={{ duration: 0.25 }}
          role="dialog"
          aria-label="Threat details"
        >
          <div className="tm-details-head">
            <div>
              <div className="tm-pill" style={{ color: SEVERITY_COLOR[e.severity], borderColor: SEVERITY_COLOR[e.severity] }}>
                {e.severity?.toUpperCase()}
              </div>
              <h3>{e.title}</h3>
            </div>
            <button type="button" className="btn-ghost" onClick={() => selectEvent(null)} aria-label="Close">✕</button>
          </div>

          <p className="tm-details-desc">{e.description}</p>

          <dl className="tm-dl">
            <div><dt>Type</dt><dd>{TYPE_LABELS[e.type] || e.type}</dd></div>
            <div><dt>Country</dt><dd>{e.country_name || e.country}</dd></div>
            <div><dt>Source</dt><dd>{e.source}</dd></div>
            <div><dt>Date</dt><dd>{e.timestamp ? new Date(e.timestamp).toLocaleString() : '—'}</dd></div>
            <div><dt>CVE</dt><dd className="tm-mono">{e.cve || '—'}</dd></div>
            <div><dt>CVSS</dt><dd className="tm-mono">{e.cvss ?? '—'}</dd></div>
            <div><dt>EPSS</dt><dd className="tm-mono">{e.epss ?? '—'}</dd></div>
            <div><dt>Confidence</dt><dd className="tm-mono">{Math.round((e.confidence || 0) * 100)}%</dd></div>
            <div><dt>Campaign</dt><dd>{e.campaign || '—'}</dd></div>
            {(e.source_country || e.destination_country) && (
              <div><dt>Attack path</dt><dd className="tm-mono">{e.source_country || '?'} → {e.destination_country || e.country}</dd></div>
            )}
          </dl>

          {!!e.ioc?.length && (
            <section>
              <div className="tm-section">IOC</div>
              <div className="tm-chips">
                {e.ioc.map((x) => <span key={x} className="tm-chip on tm-mono">{x}</span>)}
              </div>
            </section>
          )}

          {!!e.mitre?.length && (
            <section>
              <div className="tm-section">MITRE ATT&CK</div>
              <div className="tm-chips">
                {e.mitre.map((x) => <span key={x} className="tm-chip on tm-mono">{x}</span>)}
              </div>
            </section>
          )}

          {!!e.recommendations?.length && (
            <section>
              <div className="tm-section">Recommendations</div>
              <ul className="tm-rec">
                {e.recommendations.map((r) => <li key={r}>{r}</li>)}
              </ul>
            </section>
          )}

          {!!e.links?.length && (
            <section>
              <div className="tm-section">Official links</div>
              {e.links.map((l) => (
                <a key={l} href={l} target="_blank" rel="noreferrer" className="tm-link">{l}</a>
              ))}
            </section>
          )}
        </motion.aside>
      )}
    </AnimatePresence>
  )
}
