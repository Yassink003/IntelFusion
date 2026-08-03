import { useEffect, useMemo, useState } from 'react'
import client from '../api/client'

const STEP_LABELS = {
  signalement: 'Signalement',
  sms: 'SMS',
  url: 'URL',
  ioc: 'Extraction IOC',
  whois: 'WHOIS',
  dns: 'DNS',
  virustotal: 'VirusTotal',
  openphish: 'OpenPhish',
  correlation: 'Corrélation',
  campagne: 'Campagne',
  features: 'Features rapport',
  rapport: 'Rapport CTI',
}

const EXAMPLES = [
  `Barid Bank: Votre compte est suspendu. Confirmez ici https://barid-secure-ma.com/login avant 24h.`,
  `CIH: Code OTP 48219. Si vous n'êtes pas à l'origine, cliquez www.cih-verif.online/otp`,
  `Amana Express: Colis bloqué à Casa. Payez 35 MAD via http://livraison-amana-ma.net/pay`,
]

const STRENGTH = {
  critical: 'var(--critical)',
  high: 'var(--warning)',
  medium: 'var(--accent)',
  low: 'var(--teal)',
}

const EXPORTS = [
  { id: 'pdf', label: 'PDF CTI', desc: 'Rapport équipe CTI', accent: true },
  { id: 'json', label: 'JSON', desc: 'Données structurées' },
  { id: 'csv', label: 'CSV', desc: 'IOC & métadonnées' },
  { id: 'markdown', label: 'Markdown', desc: 'Narratif .md' },
  { id: 'html', label: 'HTML', desc: 'Rapport web' },
  { id: 'stix', label: 'STIX 2.1', desc: 'Partage threat intel' },
]

const KG_COLORS = {
  fraud_report: '#e8914a',
  classification: '#ffb06a',
  campaign: '#5b8def',
  related_report: '#9a948a',
  url: '#3dbaa0',
  domain: '#3dbaa0',
  phone: '#e0a33f',
  'att&ck': '#e0524a',
  ioc: '#9a948a',
}

function ExportBar({ reportId }) {
  const [busy, setBusy] = useState(null)
  const [err, setErr] = useState('')
  const [ok, setOk] = useState('')

  async function download(fmt) {
    if (!reportId) return
    setBusy(fmt)
    setErr('')
    setOk('')
    try {
      const res = await client.get(`/cfi/reports/${reportId}/export`, {
        params: { format: fmt },
        responseType: 'blob',
      })
      const disposition = res.headers['content-disposition'] || ''
      const match = /filename="?([^"]+)"?/.exec(disposition)
      const filename = match?.[1] || `IntelFusion_CFI.${fmt === 'stix' ? 'stix.json' : fmt === 'markdown' ? 'md' : fmt}`
      const url = URL.createObjectURL(res.data)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      setOk(`${fmt.toUpperCase()} téléchargé`)
      setTimeout(() => setOk(''), 2500)
    } catch {
      setErr(`Export ${fmt} impossible`)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="card" style={{
      borderColor: 'var(--border-strong)',
      background: 'linear-gradient(145deg, rgba(232,145,74,0.1), rgba(16,18,26,0.5) 50%, rgba(61,186,160,0.06))',
    }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap', marginBottom: 14 }}>
        <div>
          <div className="section-title" style={{ marginBottom: 4 }}>Exporter le rapport</div>
          <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            Formats CTI — PDF style équipe · STIX 2.1 pour partage partenaires
          </div>
        </div>
        <div style={{ fontSize: 11, fontFamily: 'var(--font-mono)', color: ok ? 'var(--teal)' : err ? 'var(--critical)' : 'var(--text-muted)' }}>
          {busy ? `Génération ${busy}…` : ok || err || 'TLP:AMBER'}
        </div>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 8 }}>
        {EXPORTS.map((f) => (
          <button
            key={f.id}
            type="button"
            onClick={() => download(f.id)}
            disabled={!!busy}
            className={f.accent ? 'btn' : 'btn-ghost'}
            style={{
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'flex-start',
              gap: 2,
              padding: '12px 14px',
              textAlign: 'left',
              opacity: busy && busy !== f.id ? 0.45 : 1,
              transform: busy === f.id ? 'scale(0.98)' : undefined,
              transition: 'transform 0.15s ease, opacity 0.15s ease',
              boxShadow: f.accent ? undefined : 'none',
            }}
          >
            <span style={{ fontWeight: 700, fontSize: 13 }}>{busy === f.id ? '…' : f.label}</span>
            <span style={{ fontSize: 11, opacity: 0.75, fontWeight: 400 }}>{f.desc}</span>
          </button>
        ))}
      </div>
    </div>
  )
}

function MiniKnowledgeGraph({ graph }) {
  const layout = useMemo(() => {
    const nodes = graph?.nodes || []
    const w = 520
    const h = 260
    const cx = w / 2
    const cy = h / 2
    const placed = {}
    const byType = {}
    nodes.forEach((n) => {
      byType[n.type] = byType[n.type] || []
      byType[n.type].push(n)
    })
    Object.keys(byType).forEach((type, ti) => {
      const ring = 50 + ti * 38
      byType[type].forEach((n, i) => {
        const a = (i / Math.max(byType[type].length, 1)) * Math.PI * 2 + ti * 0.4
        placed[n.id] = { ...n, x: cx + Math.cos(a) * ring, y: cy + Math.sin(a) * ring }
      })
    })
    return { placed, w, h }
  }, [graph])

  if (!graph?.nodes?.length) {
    return <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>Graphe vide</div>
  }

  return (
    <div>
      <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 8 }}>
        {graph.stats?.nodes} nœuds · {graph.stats?.edges} relations
      </div>
      <svg width="100%" viewBox={`0 0 ${layout.w} ${layout.h}`} style={{ background: 'rgba(8,9,14,0.35)', borderRadius: 12 }}>
        {(graph.edges || []).map((e, i) => {
          const a = layout.placed[e.source]
          const b = layout.placed[e.target]
          if (!a || !b) return null
          return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="rgba(255,255,255,0.15)" strokeWidth="1" />
        })}
        {Object.values(layout.placed).map((n) => (
          <g key={n.id}>
            <circle cx={n.x} cy={n.y} r={6} fill={KG_COLORS[n.type] || '#9a948a'} />
            <text x={n.x + 9} y={n.y + 3} fill="var(--text-secondary)" fontSize="9" fontFamily="var(--font-mono)">
              {(n.label || '').length > 18 ? `${n.label.slice(0, 16)}…` : n.label}
            </text>
          </g>
        ))}
      </svg>
    </div>
  )
}

function FeatureReport({ features, markdown, reportId }) {
  if (!features) {
    return (
      <div className="card">
        <div className="section-title">Rapport d&apos;investigation CTI</div>
        <pre style={{ margin: 0, whiteSpace: 'pre-wrap', fontFamily: 'var(--font-sans)', fontSize: 13, lineHeight: 1.55, color: 'var(--text-secondary)', maxHeight: 420, overflow: 'auto' }}>
          {markdown || 'Rapport non généré — relancez une analyse pour les nouvelles features.'}
        </pre>
      </div>
    )
  }

  const {
    classification,
    evidence = [],
    score_detail: score,
    iocs_enriched: iocs = [],
    attack,
    kill_chain: kc,
    timeline = [],
    correlation,
    confidence,
    why_fraudulent: why,
    potential_impact: impact,
    soc_actions: soc,
    knowledge_graph: kg,
    executive_card: execCard,
    auth_assessment: auth,
    threat_intelligence: ti,
    campaign_stats: camp,
    ttps,
  } = features

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <ExportBar reportId={reportId} />

      {why && (
        <div className="card" style={{ borderColor: 'var(--border-strong)', background: 'linear-gradient(135deg, rgba(232,145,74,0.12), transparent)' }}>
          <div className="section-title">{why.question || 'Pourquoi ce message est-il frauduleux ?'}</div>
          <p style={{ margin: '0 0 10px', fontSize: 14, lineHeight: 1.55, color: 'var(--text-primary)' }}>{why.answer}</p>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <span className="pill">Verdict: {why.verdict}</span>
            {why.fraud_label && <span className="pill">{why.fraud_label}</span>}
          </div>
          {(why.key_reasons || []).length > 0 && (
            <ul style={{ margin: '12px 0 0', paddingLeft: 18, fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              {why.key_reasons.map((r, i) => <li key={i}>{r}</li>)}
            </ul>
          )}
        </div>
      )}

      {features.executive_card && (
        <div className="card" style={{ borderColor: 'var(--border-strong)' }}>
          <div className="section-title">Executive Card</div>
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
            <div>
              <div style={{ fontFamily: 'var(--font-display)', fontSize: 20 }}>{execCard?.headline}</div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
                {execCard?.producer} · TLP:{execCard?.tlp}
              </div>
            </div>
            <div style={{ textAlign: 'right' }}>
              <div className={`severity-${execCard?.severity}`} style={{ fontSize: 22, fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
                {execCard?.verdict}
              </div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                score {execCard?.risk_score} · conf {execCard?.confidence_percent}%
              </div>
            </div>
          </div>
          <p style={{ fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5, marginBottom: 0 }}>
            {execCard?.executive_summary}
          </p>
        </div>
      )}

      {auth?.rows?.length > 0 && (
        <div className="card">
          <div className="section-title">Évaluation technique</div>
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
              <thead>
                <tr style={{ textAlign: 'left', color: 'var(--text-muted)', fontSize: 11, textTransform: 'uppercase' }}>
                  <th style={{ padding: '8px 6px', borderBottom: '1px solid var(--border)' }}>Élément</th>
                  <th style={{ padding: '8px 6px', borderBottom: '1px solid var(--border)' }}>Résultat</th>
                  <th style={{ padding: '8px 6px', borderBottom: '1px solid var(--border)', textAlign: 'right' }}>Confiance</th>
                </tr>
              </thead>
              <tbody>
                {auth.rows.map((r) => (
                  <tr key={r.element}>
                    <td style={{ padding: '8px 6px', borderBottom: '1px solid var(--border)' }}>{r.element}</td>
                    <td style={{ padding: '8px 6px', borderBottom: '1px solid var(--border)', color: String(r.result).match(/FAIL|Oui|Absent|Incomplet/i) ? 'var(--critical)' : 'inherit' }}>{r.result}</td>
                    <td style={{ padding: '8px 6px', borderBottom: '1px solid var(--border)', textAlign: 'right', fontFamily: 'var(--font-mono)' }}>{r.confidence} %</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <div className="section-title">1. Classification de la fraude</div>
        <div style={{ fontWeight: 600 }}>{classification?.label || classification?.code}</div>
        <div style={{ fontSize: 12, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: 4 }}>
          {classification?.code} · canal {classification?.channel} · {classification?.market}
        </div>
      </div>

      <div className="card">
        <div className="section-title">2. Les preuves</div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {evidence.map((e) => (
            <div key={e.id} style={{ padding: '8px 10px', borderRadius: 10, border: '1px solid var(--border)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>{e.id} · {e.category}</span>
                <span style={{ fontSize: 11, color: STRENGTH[e.strength] || 'var(--text-muted)', textTransform: 'uppercase' }}>{e.strength}</span>
              </div>
              <div style={{ fontSize: 13, marginTop: 4 }}>{e.statement}</div>
              {e.detail && <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}>{e.detail}</div>}
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <div className="section-title">3. Score détaillé</div>
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 10, marginBottom: 10 }}>
          <span className={`severity-${score?.severity}`} style={{ fontSize: 28, fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
            {score?.total ?? '—'}
          </span>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>/ {score?.max ?? 99} · {score?.severity}</span>
        </div>
        {(score?.factors || []).map((f) => (
          <div key={f.name} style={{ display: 'flex', justifyContent: 'space-between', gap: 10, fontSize: 12, marginBottom: 4 }}>
            <span style={{ color: 'var(--text-secondary)' }}>{f.reason}</span>
            <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-bright)', flexShrink: 0 }}>+{f.points}</span>
          </div>
        ))}
      </div>

      <div className="card">
        <div className="section-title">4. IOC enrichis</div>
        {iocs.map((ioc, i) => (
          <div key={i} style={{ padding: '8px 10px', borderRadius: 10, border: '1px solid var(--border)', marginBottom: 6 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, wordBreak: 'break-all' }}>
                <span className="pill" style={{ marginRight: 6 }}>{ioc.type}</span>{ioc.value}
              </span>
              <span style={{ fontSize: 11, color: STRENGTH[ioc.risk] || 'var(--text-muted)' }}>{ioc.risk}</span>
            </div>
          </div>
        ))}
      </div>

      <div className="card">
        <div className="section-title">5. ATT&CK</div>
        {(attack?.techniques || []).map((t) => (
          <div key={t.id} style={{ fontSize: 13, marginBottom: 4 }}>
            <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-bright)' }}>{t.id}</span> {t.name}
            <span style={{ color: 'var(--text-muted)' }}> · {t.tactic}</span>
          </div>
        ))}
      </div>

      {ttps?.procedures?.length > 0 && (
        <div className="card">
          <div className="section-title">TTPs</div>
          {ttps.procedures.map((p) => (
            <div key={p.technique_id} style={{ marginBottom: 10, paddingBottom: 8, borderBottom: '1px solid var(--border)' }}>
              <div style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-bright)', fontSize: 12 }}>{p.technique_id}</div>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{p.technique} · {p.tactic}</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{p.procedure}</div>
            </div>
          ))}
        </div>
      )}

      {ti && (
        <div className="card">
          <div className="section-title">Threat Intelligence</div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 8 }}>
            Sources: {(ti.sources || []).join(' · ')}
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8, marginBottom: 8 }}>
            <div className="pill">OpenPhish: {ti.openphish?.listed ? 'HIT' : 'clean'}</div>
            <div className="pill">VT: {ti.virustotal_summary?.artifacts || 0} artefacts</div>
            <div className="pill">IOC: {ti.ioc_count || 0}</div>
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
            Share: {(ti.sharing || []).join(' → ')}
          </div>
        </div>
      )}

      {camp && (
        <div className="card">
          <div className="section-title">Statistiques de campagne</div>
          <div style={{ fontWeight: 600 }}>{camp.campaign_name || 'Signalement isolé'}</div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
            {camp.matched_reports || 0} match(es) · {camp.shared_iocs_count || 0} IOC partagés · confiance {Math.round((camp.confidence || 0) * 100)}%
          </div>
        </div>
      )}

      <div className="card">
        <div className="section-title">6. Kill Chain</div>
        <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 8 }}>
          {kc?.model} · phase: <strong style={{ color: 'var(--accent-bright)' }}>{kc?.current_stage}</strong>
        </div>
        {Object.entries(kc?.phases || {}).map(([phase, v]) => (
          <div key={phase} style={{ display: 'grid', gridTemplateColumns: '140px 90px 1fr', gap: 8, fontSize: 12, marginBottom: 4 }}>
            <span style={{ fontFamily: 'var(--font-mono)' }}>{phase}</span>
            <span style={{ color: v.status === 'observed' ? 'var(--teal)' : 'var(--text-muted)' }}>{v.status}</span>
            <span style={{ color: 'var(--text-secondary)' }}>{v.detail}</span>
          </div>
        ))}
      </div>

      <div className="card">
        <div className="section-title">7. Timeline</div>
        <div style={{ borderLeft: '2px solid var(--border)', paddingLeft: 12, marginLeft: 4 }}>
          {timeline.map((e, i) => (
            <div key={i} style={{ marginBottom: 8 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{e.title}</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{e.detail}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <div className="section-title">8. Corrélation</div>
        <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>{correlation?.summary}</p>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 8 }}>
          {(correlation?.shared_iocs || []).map((x) => <span key={x} className="pill">{x}</span>)}
        </div>
      </div>

      <div className="card">
        <div className="section-title">9. Niveau de confiance</div>
        <div style={{ fontSize: 28, fontFamily: 'var(--font-mono)', fontWeight: 700, color: 'var(--teal)' }}>
          {confidence?.percent ?? '—'}%
        </div>
        <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>Confiance {confidence?.label}</div>
      </div>

      <div className="card">
        <div className="section-title">10. Impact potentiel</div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8, marginBottom: 10 }}>
          {[
            ['Global', impact?.overall],
            ['Financier', impact?.financial?.level],
            ['Réputation', impact?.reputational?.level],
          ].map(([l, v]) => (
            <div key={l} style={{ padding: 10, borderRadius: 10, border: '1px solid var(--border)' }}>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{l}</div>
              <div style={{ fontWeight: 700, color: STRENGTH[v] || 'var(--text-primary)', textTransform: 'uppercase', fontSize: 13 }}>{v || '—'}</div>
            </div>
          ))}
        </div>
        <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5 }}>{impact?.summary}</p>
        <div style={{ marginTop: 8, fontSize: 12, color: 'var(--text-muted)' }}>
          Victimes: {impact?.victims?.primary} · échelle {impact?.victims?.scale}
        </div>
        <div style={{ marginTop: 6, fontSize: 12, color: 'var(--text-secondary)' }}>
          CIA — C:{impact?.cia?.confidentiality} · I:{impact?.cia?.integrity} · A:{impact?.cia?.availability}
        </div>
      </div>

      <div className="card">
        <div className="section-title">11. Actions recommandées SOC</div>
        <div style={{ fontSize: 12, color: 'var(--accent-bright)', marginBottom: 10, fontFamily: 'var(--font-mono)' }}>
          SLA {soc?.sla}
        </div>
        {[...(soc?.immediate || []), ...(soc?.containment || [])].map((a) => (
          <div key={a.id} style={{ padding: '10px 12px', borderRadius: 10, border: '1px solid var(--border)', marginBottom: 6 }}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 4 }}>
              <span className="pill" style={{ background: a.priority === 'P1' ? 'rgba(224,82,74,0.2)' : 'var(--accent-bg)' }}>{a.priority}</span>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-muted)' }}>{a.id}</span>
              <span style={{ fontSize: 11, color: 'var(--text-muted)', marginLeft: 'auto' }}>{a.owner}</span>
            </div>
            <div style={{ fontSize: 13 }}>{a.action}</div>
          </div>
        ))}
        <div style={{ marginTop: 10, fontSize: 12, color: 'var(--text-secondary)' }}>
          Escalade: {(soc?.escalation || []).join(' → ')}
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 8 }}>
          {(soc?.playbook || []).map((p) => <span key={p} className="pill">{p}</span>)}
        </div>
      </div>

      <div className="card">
        <div className="section-title">12. Knowledge Graph</div>
        <MiniKnowledgeGraph graph={kg} />
      </div>

      <details className="card">
        <summary style={{ cursor: 'pointer', fontWeight: 600 }}>Rapport Markdown complet</summary>
        <pre style={{ marginTop: 12, whiteSpace: 'pre-wrap', fontFamily: 'var(--font-sans)', fontSize: 13, lineHeight: 1.55, color: 'var(--text-secondary)' }}>
          {markdown}
        </pre>
      </details>
    </div>
  )
}

export default function CfiPage() {
  const [content, setContent] = useState(EXAMPLES[0])
  const [channel, setChannel] = useState('sms')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [active, setActive] = useState(null)
  const [reports, setReports] = useState([])
  const [campaigns, setCampaigns] = useState([])
  const [stats, setStats] = useState(null)
  const [steps, setSteps] = useState([])
  const [tab, setTab] = useState('investigate')

  async function refreshLists() {
    const [r, c, s, p] = await Promise.all([
      client.get('/cfi/reports?limit=30'),
      client.get('/cfi/campaigns'),
      client.get('/cfi/stats'),
      client.get('/cfi/pipeline'),
    ])
    setReports(r.data || [])
    setCampaigns(c.data || [])
    setStats(s.data)
    setSteps(p.data?.steps || [])
  }

  useEffect(() => {
    refreshLists().catch(() => {})
  }, [])

  async function submit(e) {
    e.preventDefault()
    setLoading(true)
    setError('')
    try {
      const { data } = await client.post('/cfi/reports', {
        content,
        channel,
        source: 'manual',
        reporter: 'analyste-demo',
      })
      setActive(data)
      setTab('investigate')
      await refreshLists()
    } catch (err) {
      setError(err.response?.data?.detail || 'Analyse CFI impossible')
    } finally {
      setLoading(false)
    }
  }

  async function openReport(id) {
    const { data } = await client.get(`/cfi/reports/${id}`)
    setActive(data)
    setTab('investigate')
  }

  const pipeline = active?.pipeline || {}
  const orderedSteps = active?.pipeline_steps || steps
  const features = active?.features || pipeline.features

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card" style={{ borderColor: 'var(--border-strong)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <div className="section-title" style={{ marginBottom: 6 }}>Cyber Fraud Intelligence (CFI)</div>
            <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5, maxWidth: 720 }}>
              Investigation automatisée + exports CTI (PDF, STIX, JSON…). Inclut impact, actions SOC et Knowledge Graph.
            </p>
          </div>
          {stats && (
            <div style={{ display: 'flex', gap: 10 }}>
              {[
                ['Signalements', stats.reports],
                ['Campagnes', stats.campaigns],
                ['Haut risque', stats.high_risk],
              ].map(([l, v]) => (
                <div key={l} style={{ textAlign: 'center', minWidth: 72 }}>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 20, fontWeight: 700 }}>{v}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{l}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div style={{ display: 'flex', gap: 8 }}>
        {[
          ['investigate', 'Investiguer'],
          ['campaigns', 'Campagnes'],
          ['history', 'Historique'],
        ].map(([k, label]) => (
          <button
            key={k}
            className={tab === k ? 'btn' : 'btn-ghost'}
            style={{ boxShadow: tab === k ? undefined : 'none' }}
            onClick={() => setTab(k)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'investigate' && (
        <div className="grid-2">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <form className="card" onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="section-title">Nouveau signalement</div>
              <select value={channel} onChange={(e) => setChannel(e.target.value)}>
                <option value="sms">SMS</option>
                <option value="email">Email</option>
                <option value="web">Web / URL</option>
                <option value="social">Réseau social</option>
                <option value="call">Appel / WhatsApp</option>
              </select>
              <textarea
                rows={6}
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="Collez le SMS / e-mail / message de fraude…"
                required
              />
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {EXAMPLES.map((ex, i) => (
                  <button key={i} type="button" className="btn-ghost" style={{ fontSize: 11 }} onClick={() => setContent(ex)}>
                    Exemple {i + 1}
                  </button>
                ))}
              </div>
              <button className="btn" type="submit" disabled={loading} style={{ alignSelf: 'flex-start' }}>
                {loading ? 'Pipeline CFI en cours…' : 'Analyser (pipeline complet)'}
              </button>
              {error && <p style={{ color: 'var(--critical)', fontSize: 13 }}>{error}</p>}
            </form>

            {active && (
              <div className="card">
                <div className="section-title">Pipeline d&apos;analyse</div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {orderedSteps.map((step, idx) => {
                    const done = pipeline[step] != null || (step === 'campagne' && pipeline.correlation)
                    return (
                      <div
                        key={step}
                        style={{
                          display: 'flex',
                          gap: 10,
                          alignItems: 'center',
                          padding: '8px 10px',
                          borderRadius: 10,
                          border: `1px solid ${done ? 'var(--border-strong)' : 'var(--border)'}`,
                          background: done ? 'var(--accent-bg)' : 'transparent',
                        }}
                      >
                        <span style={{
                          width: 22, height: 22, borderRadius: 11, display: 'grid', placeItems: 'center',
                          fontSize: 11, fontFamily: 'var(--font-mono)',
                          background: done ? 'var(--accent)' : 'var(--bg-panel-2)',
                          color: done ? '#1a1008' : 'var(--text-muted)',
                          fontWeight: 700,
                        }}
                        >
                          {idx + 1}
                        </span>
                        <div style={{ flex: 1 }}>
                          <div style={{ fontSize: 13, fontWeight: 600 }}>{STEP_LABELS[step] || step}</div>
                        </div>
                        <span style={{ fontSize: 11, color: done ? 'var(--teal)' : 'var(--text-muted)' }}>
                          {done ? 'OK' : '—'}
                        </span>
                      </div>
                    )
                  })}
                </div>
              </div>
            )}
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {!active && (
              <div className="card" style={{ color: 'var(--text-secondary)', fontSize: 14 }}>
                Soumettez un signalement pour obtenir le rapport complet et les exports multi-formats.
              </div>
            )}

            {active && (
              <>
                <div className="card">
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                    <div>
                      <div style={{ fontWeight: 600 }}>{features?.classification?.label || active.fraud_type || 'fraude'}</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                        {active.id?.slice(0, 8)} · {active.channel} · {active.status}
                      </div>
                    </div>
                    <div style={{ textAlign: 'right' }}>
                      <div className={`severity-${active.severity}`} style={{ fontSize: 22, fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
                        {Math.round(active.risk_score || 0)}
                      </div>
                      <div style={{ fontSize: 11, textTransform: 'uppercase' }}>{active.severity}</div>
                    </div>
                  </div>
                </div>
                <FeatureReport features={features} markdown={active.investigation_report} reportId={active.id} />
              </>
            )}
          </div>
        </div>
      )}

      {tab === 'campaigns' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {!campaigns.length && (
            <div className="card" style={{ color: 'var(--text-secondary)' }}>
              Aucune campagne. Analysez 2 signalements partageant une URL/domaine.
            </div>
          )}
          {campaigns.map((c) => (
            <div key={c.id} className="card">
              <div style={{ fontWeight: 600 }}>{c.name}</div>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                {c.fraud_type} · {c.report_count} signalements · confiance {Math.round((c.confidence || 0) * 100)}%
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === 'history' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {reports.map((r) => (
            <button
              key={r.id}
              className="card"
              onClick={() => openReport(r.id)}
              style={{ textAlign: 'left', cursor: 'pointer' }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <div>
                  <div style={{ fontWeight: 600, fontSize: 14 }}>{r.fraud_type || 'signalement'}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{(r.raw_content || '').slice(0, 100)}…</div>
                </div>
                <span className={`severity-${r.severity}`} style={{ fontFamily: 'var(--font-mono)' }}>
                  {Math.round(r.risk_score || 0)}
                </span>
              </div>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
