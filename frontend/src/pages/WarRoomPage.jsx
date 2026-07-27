import { useCallback, useEffect, useRef, useState } from 'react'
import client from '../api/client'
import ExpertAvatar from '../components/Experts/ExpertAvatar.jsx'

const PHASE_COLOR = {
  detect: '#e8914a',
  enrich: '#3dbaa0',
  asset: '#5b8def',
  threat: '#e0524a',
  expert: '#c9a227',
  ticket: '#9b6b9e',
  contain: '#6fae5c',
}

export default function WarRoomPage() {
  const [scenario, setScenario] = useState(null)
  const [activeIdx, setActiveIdx] = useState(-1)
  const [playing, setPlaying] = useState(false)
  const [lines, setLines] = useState([])
  const [report, setReport] = useState(null)
  const [loadingReport, setLoadingReport] = useState(false)
  const [error, setError] = useState('')
  const [iocInput, setIocInput] = useState('185.220.101.47')
  const timerRef = useRef(null)
  const narratedRef = useRef(new Set())

  const loadScenario = useCallback(async (ioc) => {
    setError('')
    setReport(null)
    setLines([])
    setActiveIdx(-1)
    setPlaying(false)
    narratedRef.current = new Set()
    try {
      const { data } = await client.get('/war-room/scenario', { params: ioc ? { ioc } : {} })
      setScenario(data)
    } catch {
      setError('Impossible de charger le scénario War Room.')
    }
  }, [])

  useEffect(() => {
    loadScenario(iocInput)
    return () => { if (timerRef.current) clearInterval(timerRef.current) }
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const narrateEvent = useCallback(async (sc, event) => {
    if (!event || narratedRef.current.has(event.id)) return
    narratedRef.current.add(event.id)
    try {
      const { data } = await client.post('/war-room/narrate', {
        scenario: sc,
        event_id: event.id,
      })
      setLines((prev) => [...prev, data])
    } catch {
      setLines((prev) => [...prev, {
        event_id: event.id,
        clock: event.clock,
        line: `${event.clock} — ${event.title}. ${event.detail}`,
        phase: event.phase,
      }])
    }
  }, [])

  useEffect(() => {
    if (!playing || !scenario) return undefined
    const events = scenario.events || []

    // Avance d'un cran immédiatement
    setActiveIdx((prev) => {
      const start = prev < 0 ? 0 : prev
      const ev = events[start]
      if (ev) narrateEvent(scenario, ev)
      return start
    })

    timerRef.current = setInterval(() => {
      setActiveIdx((prev) => {
        const next = prev + 1
        if (next >= events.length) {
          setPlaying(false)
          return prev
        }
        narrateEvent(scenario, events[next])
        return next
      })
    }, 2400)

    return () => clearInterval(timerRef.current)
  }, [playing, scenario, narrateEvent])

  function play() {
    if (!scenario) return
    if (activeIdx >= (scenario.events?.length || 0) - 1) {
      setActiveIdx(-1)
      setLines([])
      narratedRef.current = new Set()
    }
    setPlaying(true)
  }

  function pause() {
    setPlaying(false)
  }

  function reset() {
    setPlaying(false)
    setActiveIdx(-1)
    setLines([])
    setReport(null)
    narratedRef.current = new Set()
  }

  async function generateReport() {
    if (!scenario) return
    setLoadingReport(true)
    try {
      const { data } = await client.post('/war-room/report', {
        scenario,
        narrative_lines: lines.map((l) => l.line),
      })
      setReport(data)
    } catch {
      setError('Échec génération rapport board.')
    } finally {
      setLoadingReport(false)
    }
  }

  function downloadReport() {
    if (!report?.markdown) return
    const blob = new Blob([report.markdown], { type: 'text/markdown;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `vigil-board-report-${scenario?.id || 'warroom'}.md`
    a.click()
    URL.revokeObjectURL(url)
  }

  const events = scenario?.events || []
  const current = activeIdx >= 0 ? events[activeIdx] : null
  const progress = events.length ? Math.max(0, (activeIdx + 1) / events.length) : 0

  return (
    <div className="fade-in war-room" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <style>{`
        .war-room .wr-pulse {
          animation: wrPulse 1.6s ease-in-out infinite;
        }
        @keyframes wrPulse {
          0%, 100% { box-shadow: 0 0 0 0 rgba(224,82,74,0.45); }
          50% { box-shadow: 0 0 0 12px rgba(224,82,74,0); }
        }
        .war-room .wr-node {
          transition: transform 0.35s ease, border-color 0.35s ease, background 0.35s ease;
        }
        .war-room .wr-node.active {
          transform: scale(1.08);
        }
        .war-room .wr-line-in {
          animation: wrFade 0.45s ease both;
        }
        @keyframes wrFade {
          from { opacity: 0; transform: translateY(8px); }
          to { opacity: 1; transform: translateY(0); }
        }
        .war-room .wr-scan {
          background: linear-gradient(90deg, transparent, rgba(232,145,74,0.15), transparent);
          background-size: 200% 100%;
          animation: wrScan 3.5s linear infinite;
        }
        @keyframes wrScan {
          from { background-position: 200% 0; }
          to { background-position: -200% 0; }
        }
      `}</style>

      {/* Header */}
      <div className="card wr-scan" style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        gap: 16,
        borderColor: 'rgba(224,82,74,0.35)',
        background: 'linear-gradient(135deg, rgba(224,82,74,0.12), rgba(16,18,26,0.8))',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
          <div className="wr-pulse" style={{
            width: 14, height: 14, borderRadius: 7, background: 'var(--critical)',
          }} />
          <div>
            <div style={{ fontFamily: 'var(--font-display)', fontStyle: 'italic', fontSize: 26, lineHeight: 1.1 }}>
              War Room
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
              {scenario?.subtitle || 'Narrative live d\'incident'}
              {scenario && (
                <span style={{ fontFamily: 'var(--font-mono)', marginLeft: 10, color: 'var(--accent-bright)' }}>
                  {scenario.id}
                </span>
              )}
            </div>
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <input
            style={{ width: 180, fontSize: 12, fontFamily: 'var(--font-mono)' }}
            value={iocInput}
            onChange={(e) => setIocInput(e.target.value)}
            placeholder="IOC seed"
          />
          <button className="btn-ghost" style={{ fontSize: 12 }} onClick={() => loadScenario(iocInput)}>
            Nouveau scénario
          </button>
          {!playing ? (
            <button className="btn" onClick={play}>▶ Lancer la narrative</button>
          ) : (
            <button className="btn-ghost" onClick={pause}>❚❚ Pause</button>
          )}
          <button className="btn-ghost" onClick={reset}>Reset</button>
          <button className="btn" onClick={generateReport} disabled={loadingReport || !scenario}>
            {loadingReport ? '…' : 'Générer rapport board'}
          </button>
        </div>
      </div>

      {error && <div className="card" style={{ color: 'var(--critical)' }}>{error}</div>}

      {/* KPI strip */}
      {scenario && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 10 }}>
          {[
            { label: 'Sévérité', value: scenario.severity, tone: 'critical' },
            { label: 'Risk score', value: scenario.risk_score, tone: 'high' },
            { label: 'IOC', value: scenario.ioc, mono: true },
            { label: 'Asset', value: scenario.asset, mono: true },
            { label: 'Expert', value: scenario.expert },
          ].map((k) => (
            <div key={k.label} className="card" style={{ padding: '12px 14px' }}>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 6 }}>{k.label}</div>
              <div style={{
                fontSize: k.mono ? 12 : 18,
                fontFamily: k.mono ? 'var(--font-mono)' : 'var(--font-sans)',
                fontWeight: 600,
                color: k.tone === 'critical' ? 'var(--critical)' : k.tone === 'high' ? 'var(--accent)' : 'var(--text-primary)',
                wordBreak: 'break-all',
              }}>
                {k.value}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Progress */}
      <div style={{ height: 4, borderRadius: 4, background: 'rgba(255,255,255,0.06)', overflow: 'hidden' }}>
        <div style={{
          height: '100%',
          width: `${progress * 100}%`,
          background: 'linear-gradient(90deg, var(--accent), var(--critical))',
          transition: 'width 0.5s ease',
        }} />
      </div>

      {/* Timeline */}
      <div className="card" style={{ padding: '22px 18px 28px' }}>
        <div className="section-title">Timeline narrative</div>
        <div style={{
          display: 'grid',
          gridTemplateColumns: `repeat(${Math.max(events.length, 1)}, 1fr)`,
          gap: 8,
          position: 'relative',
        }}>
          {events.map((ev, i) => {
            const active = i === activeIdx
            const done = i < activeIdx
            const color = PHASE_COLOR[ev.phase] || 'var(--accent)'
            return (
              <button
                key={ev.id}
                type="button"
                className={`wr-node ${active ? 'active' : ''}`}
                onClick={() => {
                  setActiveIdx(i)
                  if (scenario) narrateEvent(scenario, ev)
                }}
                style={{
                  textAlign: 'left',
                  background: active ? `${color}22` : 'rgba(8,9,14,0.45)',
                  border: `1px solid ${active || done ? color : 'var(--border)'}`,
                  borderRadius: 14,
                  padding: 12,
                  cursor: 'pointer',
                  color: 'inherit',
                  minHeight: 120,
                }}
              >
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color, marginBottom: 6 }}>
                  {ev.clock}
                </div>
                <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 6 }}>{ev.title}</div>
                <div style={{ fontSize: 11, color: 'var(--text-secondary)', lineHeight: 1.4 }}>
                  {ev.detail.slice(0, 90)}{ev.detail.length > 90 ? '…' : ''}
                </div>
                {ev.phase === 'expert' && ev.meta && (
                  <div style={{ marginTop: 10 }}>
                    <ExpertAvatar
                      logoKey={ev.meta.logo_key}
                      color={ev.meta.avatar_color}
                      name={ev.meta.expert || ''}
                      size={36}
                    />
                  </div>
                )}
              </button>
            )
          })}
        </div>
      </div>

      <div className="grid-2">
        {/* Live narration */}
        <div className="card" style={{ minHeight: 320, display: 'flex', flexDirection: 'column' }}>
          <div className="section-title">Brief live</div>
          {current && (
            <div style={{
              marginBottom: 12,
              padding: '12px 14px',
              borderRadius: 12,
              border: `1px solid ${PHASE_COLOR[current.phase] || 'var(--border)'}`,
              background: `${PHASE_COLOR[current.phase] || '#e8914a'}15`,
            }}>
              <div style={{ fontSize: 11, fontFamily: 'var(--font-mono)', color: PHASE_COLOR[current.phase] }}>
                EN COURS · {current.phase.toUpperCase()}
              </div>
              <div style={{ fontWeight: 600, marginTop: 4 }}>{current.title}</div>
            </div>
          )}
          <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 10 }}>
            {lines.map((l, i) => (
              <div key={`${l.event_id}-${i}`} className="wr-line-in" style={{
                padding: '10px 12px',
                borderRadius: 10,
                background: 'rgba(8,9,14,0.5)',
                borderLeft: `3px solid ${PHASE_COLOR[l.phase] || 'var(--accent)'}`,
              }}>
                <div style={{ fontSize: 10, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 4 }}>
                  {l.clock}
                </div>
                <div style={{ fontSize: 13, lineHeight: 1.5 }}>{l.line}</div>
              </div>
            ))}
            {!lines.length && (
              <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
                Lancez la narrative pour entendre le brief SOC en direct.
              </div>
            )}
          </div>
        </div>

        {/* Board report */}
        <div className="card" style={{ minHeight: 320, display: 'flex', flexDirection: 'column' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
            <div className="section-title" style={{ margin: 0 }}>Rapport board</div>
            {report && (
              <button className="btn-ghost" style={{ fontSize: 11 }} onClick={downloadReport}>
                Télécharger .md
              </button>
            )}
          </div>
          {!report && (
            <div style={{ color: 'var(--text-muted)', fontSize: 13, lineHeight: 1.5 }}>
              Après la narrative (ou à tout moment), générez un rapport exécutif d’une page
              pour la direction : situation, impact, décisions, prochaines 24h.
            </div>
          )}
          {report && (
            <pre style={{
              flex: 1,
              margin: 0,
              overflow: 'auto',
              whiteSpace: 'pre-wrap',
              fontFamily: 'var(--font-sans)',
              fontSize: 13,
              lineHeight: 1.55,
              color: 'var(--text-secondary)',
            }}>
              {report.markdown}
            </pre>
          )}
        </div>
      </div>
    </div>
  )
}
