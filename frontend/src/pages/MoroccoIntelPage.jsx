import { useCallback, useEffect, useMemo, useState } from 'react'
import { AnimatePresence, motion, useMotionValue, useSpring, useTransform } from 'framer-motion'
import client from '../api/client'
import './morocco-intel.css'

const SEV_HEX = {
  low: '#6fae5c',
  medium: '#e0a33f',
  high: '#3d9eff',
  critical: '#e0524a',
}

const SECTORS = [
  { id: '', label: 'Tous secteurs' },
  { id: 'finance', label: 'Finance' },
  { id: 'telecom', label: 'Télécoms' },
  { id: 'sante', label: 'Santé' },
  { id: 'energie', label: 'Énergie' },
  { id: 'administration', label: 'Administration' },
  { id: 'eau', label: 'Eau' },
  { id: 'transport', label: 'Transport' },
]

const INCIDENT_TYPES = [
  { id: 'cve_exploitation', label: 'CVE exploitation' },
  { id: 'ransomware', label: 'Ransomware' },
  { id: 'data_leak', label: 'Fuite de données' },
  { id: 'phishing_bec', label: 'Phishing BEC' },
  { id: 'ddos', label: 'DDoS' },
]

const TABS = [
  { id: 'threats', label: 'Flux menaces', hint: 'Live' },
  { id: 'map', label: 'Radar national', hint: 'MA' },
  { id: 'remediation', label: 'Remédiation', hint: 'Plan' },
]

function AnimatedNumber({ value }) {
  const mv = useMotionValue(0)
  const spring = useSpring(mv, { stiffness: 80, damping: 18 })
  const display = useTransform(spring, (v) => Math.round(v))
  const [text, setText] = useState('0')
  useEffect(() => {
    mv.set(value || 0)
  }, [value, mv])
  useEffect(() => display.on('change', (v) => setText(String(v))), [display])
  return <span>{text}</span>
}

function ScoreRing({ score = 0, size = 56 }) {
  const r = (size - 8) / 2
  const c = 2 * Math.PI * r
  const pct = Math.max(0, Math.min(100, score)) / 100
  return (
    <svg width={size} height={size} className="ma-ring" viewBox={`0 0 ${size} ${size}`}>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgba(120,180,230,0.12)" strokeWidth="4" />
      <motion.circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke="url(#maScoreGrad)"
        strokeWidth="4"
        strokeLinecap="round"
        strokeDasharray={c}
        initial={{ strokeDashoffset: c }}
        animate={{ strokeDashoffset: c * (1 - pct) }}
        transition={{ duration: 0.9, ease: 'easeOut' }}
        transform={`rotate(-90 ${size / 2} ${size / 2})`}
      />
      <defs>
        <linearGradient id="maScoreGrad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#3d9eff" />
          <stop offset="100%" stopColor="#3dbaa0" />
        </linearGradient>
      </defs>
      <text x="50%" y="52%" textAnchor="middle" dominantBaseline="middle" className="ma-ring-text">
        {Math.round(score)}
      </text>
    </svg>
  )
}

function SeverityPulse({ severity }) {
  return (
    <span className={`ma-sev ma-sev-${severity}`}>
      <span className="ma-sev-dot" />
      {severity}
    </span>
  )
}

function MoroccoMapArt() {
  return (
    <div className="ma-map-art" aria-hidden>
      <div className="ma-map-rings">
        <span className="r1" />
        <span className="r2" />
        <span className="r3" />
      </div>
      <img
        src="/morocco-map.png"
        alt=""
        className="ma-map-img"
        draggable={false}
      />
      <span className="ma-map-core" />
    </div>
  )
}

export default function MoroccoIntelPage() {
  const [tab, setTab] = useState('threats')
  const [items, setItems] = useState([])
  const [loading, setLoading] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [sector, setSector] = useState('')
  const [minSeverity, setMinSeverity] = useState('medium')
  const [selected, setSelected] = useState(null)
  const [correlation, setCorrelation] = useState(null)
  const [sources, setSources] = useState(null)
  const [hovered, setHovered] = useState(null)

  const [remCtx, setRemCtx] = useState({
    incident_type: 'cve_exploitation',
    sector: 'finance',
    is_oiv: true,
    asset_criticality: 'high',
    cve_id: '',
    involve_personal_data: false,
    use_llm: true,
  })
  const [plan, setPlan] = useState(null)
  const [planLoading, setPlanLoading] = useState(false)

  const loadThreats = useCallback(async () => {
    setLoading(true)
    try {
      const params = { min_severity: minSeverity || undefined, limit: 80 }
      if (sector) params.sector = sector
      const { data } = await client.get('/morocco/threats', { params })
      setItems(data.items || [])
    } catch {
      setItems([])
    } finally {
      setLoading(false)
    }
  }, [sector, minSeverity])

  useEffect(() => {
    loadThreats()
    client.get('/morocco/sources').then((r) => setSources(r.data)).catch(() => {})
  }, [loadThreats])

  const stats = useMemo(() => {
    const critical = items.filter((i) => i.severity === 'critical').length
    const high = items.filter((i) => i.severity === 'high').length
    const dgssi = items.filter((i) => i.source === 'dgssi').length
    const avg =
      items.length > 0
        ? items.reduce((a, b) => a + (b.relevance_score || 0), 0) / items.length
        : 0
    return { total: items.length, critical, high, dgssi, avg }
  }, [items])

  async function openCorrelation(id) {
    setSelected(id)
    try {
      const { data } = await client.get(`/morocco/threats/${id}/correlation`)
      setCorrelation(data)
    } catch {
      setCorrelation(null)
    }
  }

  async function forceCollect() {
    setScanning(true)
    setLoading(true)
    try {
      await client.post('/morocco/collect')
      await loadThreats()
    } finally {
      setLoading(false)
      setTimeout(() => setScanning(false), 600)
    }
  }

  async function generatePlan() {
    setPlanLoading(true)
    try {
      const { data } = await client.post('/morocco/remediation', {
        ...remCtx,
        cve_id: remCtx.cve_id || null,
      })
      setPlan(data)
    } catch {
      setPlan(null)
    } finally {
      setPlanLoading(false)
    }
  }

  async function exportPdf() {
    try {
      const res = await client.post('/morocco/remediation/export.pdf', remCtx, { responseType: 'blob' })
      const url = URL.createObjectURL(res.data)
      const a = document.createElement('a')
      a.href = url
      a.download = 'remediation_maroc.pdf'
      a.click()
      URL.revokeObjectURL(url)
    } catch {
      /* ignore */
    }
  }

  const radarNodes = useMemo(() => {
    return items.slice(0, 18).map((it, i) => {
      const angle = (i / Math.max(items.length, 1)) * Math.PI * 2
      const radius = 28 + (it.relevance_score || 40) * 0.45
      return {
        ...it,
        x: 50 + Math.cos(angle) * radius * 0.55,
        y: 50 + Math.sin(angle) * radius * 0.45,
      }
    })
  }, [items])

  return (
    <div className="ma-page">
      <section className="ma-hero">
        <div className="ma-hero-glow" />
        <div className="ma-hero-grid" />
        <div className="ma-hero-main">
          <motion.div
            className="ma-hero-copy"
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55 }}
          >
            <p className="ma-kicker">Royaume du Maroc · Intelligence nationale</p>
            <h2 className="ma-title">
              Veille menaces
              <em> ancrée dans le réel</em>
            </h2>
            <p className="ma-sub">
              Collecte légale DGSSI, NVD et partenaires OSINT. Score de pertinence
              pour le paysage technologique marocain. Plans de remédiation alignés
              sur la loi 05-20.
            </p>
            <div className="ma-hero-actions">
              <button className="ma-btn-primary" onClick={forceCollect} disabled={loading}>
                <span className={`ma-scan-orb ${scanning || loading ? 'active' : ''}`} />
                {loading ? 'Balayage en cours' : 'Lancer un re-scan'}
              </button>
              <div className="ma-live">
                <span className="ma-live-dot" />
                Flux proactif 45 min
              </div>
            </div>
          </motion.div>

          <motion.div
            className="ma-hero-visual"
            initial={{ opacity: 0, scale: 0.92 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.7, delay: 0.1 }}
          >
            <MoroccoMapArt />
            {scanning && <div className="ma-scan-beam" />}
          </motion.div>
        </div>

        <div className="ma-kpi-row">
          {[
            { label: 'Menaces actives', value: stats.total, tone: 'blue' },
            { label: 'Critiques', value: stats.critical, tone: 'red' },
            { label: 'Hautes', value: stats.high, tone: 'amber' },
            { label: 'Bulletins DGSSI', value: stats.dgssi, tone: 'teal' },
            { label: 'Pertinence moy.', value: Math.round(stats.avg), tone: 'blue', suffix: '' },
          ].map((k, i) => (
            <motion.div
              key={k.label}
              className={`ma-kpi ma-kpi-${k.tone}`}
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.15 + i * 0.06 }}
            >
              <div className="ma-kpi-label">{k.label}</div>
              <div className="ma-kpi-value">
                <AnimatedNumber value={k.value} />
              </div>
            </motion.div>
          ))}
        </div>
      </section>

      <nav className="ma-tabs" role="tablist">
        {TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            className={`ma-tab ${tab === t.id ? 'active' : ''}`}
            onClick={() => setTab(t.id)}
          >
            <span className="ma-tab-hint">{t.hint}</span>
            {t.label}
            {tab === t.id && <motion.span layoutId="maTabInk" className="ma-tab-ink" />}
          </button>
        ))}
      </nav>

      <AnimatePresence mode="wait">
        {tab === 'threats' && (
          <motion.div
            key="threats"
            className="ma-split"
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -8 }}
            transition={{ duration: 0.28 }}
          >
            <div className="ma-panel">
              <div className="ma-filters">
                <select value={sector} onChange={(e) => setSector(e.target.value)}>
                  {SECTORS.map((s) => (
                    <option key={s.id || 'all'} value={s.id}>{s.label}</option>
                  ))}
                </select>
                <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)}>
                  {['low', 'medium', 'high', 'critical'].map((s) => (
                    <option key={s} value={s}>Sévérité min. {s}</option>
                  ))}
                </select>
              </div>

              <div className="ma-feed">
                {loading && items.length === 0 && (
                  <div className="ma-skeleton-stack">
                    {[1, 2, 3, 4].map((n) => <div key={n} className="ma-skeleton" />)}
                  </div>
                )}
                {!loading && items.length === 0 && (
                  <div className="ma-empty">
                    Aucune menace pour ces filtres. Lancez un re-scan pour interroger la DGSSI.
                  </div>
                )}
                <AnimatePresence>
                  {items.map((it, idx) => (
                    <motion.button
                      key={it.id}
                      layout
                      initial={{ opacity: 0, x: -12 }}
                      animate={{ opacity: 1, x: 0 }}
                      exit={{ opacity: 0 }}
                      transition={{ delay: Math.min(idx * 0.03, 0.3) }}
                      className={`ma-threat ${selected === it.id ? 'selected' : ''}`}
                      onClick={() => openCorrelation(it.id)}
                      onMouseEnter={() => setHovered(it.id)}
                      onMouseLeave={() => setHovered(null)}
                      style={{ '--sev': SEV_HEX[it.severity] || '#3d9eff' }}
                    >
                      <div className="ma-threat-rail" />
                      <div className="ma-threat-body">
                        <div className="ma-threat-top">
                          <div className="ma-threat-tags">
                            <SeverityPulse severity={it.severity} />
                            {it.source === 'dgssi' && <span className="ma-badge-dgssi">DGSSI</span>}
                            <span className="ma-src">{it.source}</span>
                          </div>
                          <ScoreRing score={it.relevance_score || 0} size={48} />
                        </div>
                        <p className="ma-threat-title">{it.title}</p>
                        {(it.cve_ids?.length > 0 || it.sector_tags?.length > 0) && (
                          <div className="ma-threat-meta">
                            {it.cve_ids?.slice(0, 3).map((c) => (
                              <span key={c} className="ma-chip">{c}</span>
                            ))}
                            {it.in_kev && <span className="ma-chip kev">KEV actif</span>}
                            {it.sector_tags?.slice(0, 2).map((s) => (
                              <span key={s} className="ma-chip soft">{s}</span>
                            ))}
                          </div>
                        )}
                      </div>
                      {(hovered === it.id || selected === it.id) && (
                        <motion.div
                          className="ma-threat-glow"
                          layoutId="threatGlow"
                          transition={{ type: 'spring', stiffness: 280, damping: 28 }}
                        />
                      )}
                    </motion.button>
                  ))}
                </AnimatePresence>
              </div>
            </div>

            <aside className="ma-panel ma-side">
              <h3 className="ma-side-title">Corrélation nationale</h3>
              {!correlation && (
                <p className="ma-side-hint">
                  Choisissez une menace à gauche pour révéler les CVE, vendors et secteurs liés
                  dans le tissu marocain.
                </p>
              )}
              <AnimatePresence mode="wait">
                {correlation && (
                  <motion.div
                    key={correlation.threat?.id}
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0 }}
                    className="ma-corr"
                  >
                    <p className="ma-corr-narrative">{correlation.narrative}</p>
                    {correlation.threat?.score_breakdown && (
                      <div className="ma-breakdown">
                        {Object.entries(correlation.threat.score_breakdown).map(([k, v]) => (
                          <div key={k} className="ma-breakdown-row">
                            <span>{k}</span>
                            <div className="ma-breakdown-bar">
                              <motion.i
                                initial={{ width: 0 }}
                                animate={{ width: `${Math.min(100, (Number(v) / 40) * 100)}%` }}
                                transition={{ duration: 0.6 }}
                              />
                            </div>
                            <strong>{Number(v).toFixed(0)}</strong>
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="ma-related">
                      {(correlation.related || []).slice(0, 8).map((r, i) => (
                        <motion.div
                          key={r.item.id}
                          className="ma-related-item"
                          initial={{ opacity: 0 }}
                          animate={{ opacity: 1 }}
                          transition={{ delay: i * 0.04 }}
                        >
                          <div className="ma-related-title">{r.item.title}</div>
                          <div className="ma-related-why">{(r.reasons || []).join(' · ')}</div>
                        </motion.div>
                      ))}
                    </div>
                    {correlation.threat?.cve_ids?.[0] && (
                      <button
                        className="ma-btn-primary full"
                        onClick={() => {
                          setRemCtx((c) => ({
                            ...c,
                            cve_id: correlation.threat.cve_ids[0],
                            sector: correlation.threat.sector_tags?.[0] || c.sector,
                            incident_type: 'cve_exploitation',
                          }))
                          setTab('remediation')
                        }}
                      >
                        Ouvrir le plan de remédiation
                      </button>
                    )}
                  </motion.div>
                )}
              </AnimatePresence>

              {sources && (
                <div className="ma-sources">
                  <h4>Sources légales</h4>
                  {Object.entries(sources.sources || {}).slice(0, 4).map(([k, v]) => (
                    <div key={k} className="ma-source-row">
                      <strong>{k}</strong>
                      <span>{v.legitimacy}</span>
                    </div>
                  ))}
                </div>
              )}
            </aside>
          </motion.div>
        )}

        {tab === 'map' && (
          <motion.div
            key="map"
            className="ma-radar-wrap"
            initial={{ opacity: 0, scale: 0.97 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0 }}
          >
            <div className="ma-radar-stage">
              <div className="ma-radar-disc">
                <div className="ma-radar-sweep" />
                {radarNodes.map((n) => (
                  <motion.button
                    key={n.id}
                    className={`ma-radar-node sev-${n.severity}`}
                    style={{ left: `${n.x}%`, top: `${n.y}%` }}
                    title={n.title}
                    onClick={() => {
                      setTab('threats')
                      openCorrelation(n.id)
                    }}
                    whileHover={{ scale: 1.4 }}
                    initial={{ scale: 0 }}
                    animate={{ scale: 1 }}
                  >
                    {n.source === 'dgssi' && <span className="ma-node-flag">D</span>}
                  </motion.button>
                ))}
                <div className="ma-radar-label">MAROC</div>
              </div>
              <div className="ma-radar-legend">
                {Object.keys(SEV_HEX).map((s) => (
                  <span key={s}><i style={{ background: SEV_HEX[s] }} />{s}</span>
                ))}
                <span><b>D</b> bulletin DGSSI</span>
              </div>
            </div>
            <div className="ma-radar-list">
              {items.slice(0, 10).map((it, i) => (
                <motion.div
                  key={it.id}
                  className="ma-radar-card"
                  style={{ borderColor: SEV_HEX[it.severity] }}
                  initial={{ opacity: 0, x: 20 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ delay: i * 0.05 }}
                >
                  <SeverityPulse severity={it.severity} />
                  <p>{it.title.slice(0, 100)}</p>
                  <small>Pertinence {Math.round(it.relevance_score || 0)}</small>
                </motion.div>
              ))}
            </div>
          </motion.div>
        )}

        {tab === 'remediation' && (
          <motion.div
            key="remediation"
            className="ma-split rem"
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
          >
            <div className="ma-panel ma-form">
              <h3 className="ma-side-title">Contexte incident</h3>
              <label>
                Type d’incident
                <select
                  value={remCtx.incident_type}
                  onChange={(e) => setRemCtx({ ...remCtx, incident_type: e.target.value })}
                >
                  {INCIDENT_TYPES.map((t) => (
                    <option key={t.id} value={t.id}>{t.label}</option>
                  ))}
                </select>
              </label>
              <label>
                Secteur
                <select
                  value={remCtx.sector}
                  onChange={(e) => setRemCtx({ ...remCtx, sector: e.target.value })}
                >
                  {SECTORS.filter((s) => s.id).map((s) => (
                    <option key={s.id} value={s.id}>{s.label}</option>
                  ))}
                </select>
              </label>
              <label>
                Criticité de l’actif
                <select
                  value={remCtx.asset_criticality}
                  onChange={(e) => setRemCtx({ ...remCtx, asset_criticality: e.target.value })}
                >
                  {['low', 'medium', 'high', 'critical'].map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </label>
              <label>
                Identifiant CVE
                <input
                  value={remCtx.cve_id}
                  onChange={(e) => setRemCtx({ ...remCtx, cve_id: e.target.value })}
                  placeholder="CVE-2025-XXXXX"
                />
              </label>
              <label className="ma-check">
                <input
                  type="checkbox"
                  checked={remCtx.is_oiv}
                  onChange={(e) => setRemCtx({ ...remCtx, is_oiv: e.target.checked })}
                />
                Entité OIV (loi 05-20)
              </label>
              <label className="ma-check">
                <input
                  type="checkbox"
                  checked={remCtx.involve_personal_data}
                  onChange={(e) => setRemCtx({ ...remCtx, involve_personal_data: e.target.checked })}
                />
                Données personnelles (loi 09-08, CNDP)
              </label>
              <div className="ma-form-actions">
                <button className="ma-btn-primary" onClick={generatePlan} disabled={planLoading}>
                  {planLoading ? 'Composition…' : 'Composer le plan'}
                </button>
                {plan && (
                  <button className="ma-btn-ghost" onClick={exportPdf}>Exporter PDF</button>
                )}
              </div>
            </div>

            <div className="ma-panel ma-plan">
              <h3 className="ma-side-title">Plan de remédiation</h3>
              {!plan && (
                <p className="ma-side-hint">
                  Les étapes naissent de templates YAML inspectables et de règles de conformité.
                  Le modèle de langage reformule seulement pour une lecture claire en PME.
                </p>
              )}
              <AnimatePresence>
                {plan && (
                  <motion.div
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    className="ma-plan-body"
                  >
                    <div className="ma-plan-summary">{plan.llm_summary}</div>
                    {plan.legal_notes?.length > 0 && (
                      <div className="ma-legal">
                        {plan.legal_notes.map((n) => (
                          <div key={n}>{n}</div>
                        ))}
                      </div>
                    )}
                    <ol className="ma-steps">
                      {plan.steps?.map((s, i) => (
                        <motion.li
                          key={s.order}
                          initial={{ opacity: 0, x: 10 }}
                          animate={{ opacity: 1, x: 0 }}
                          transition={{ delay: i * 0.05 }}
                        >
                          <span className="ma-step-num">{s.order}</span>
                          <div>
                            <p>{s.text}</p>
                            <small>{s.origin}</small>
                          </div>
                        </motion.li>
                      ))}
                    </ol>
                    <div className="ma-plan-foot">
                      Fichier {plan.template_file} · moteur {plan.engine}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}
