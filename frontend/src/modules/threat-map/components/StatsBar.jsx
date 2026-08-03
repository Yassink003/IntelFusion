import { SEVERITY_COLOR } from '../utils/severity'
import { useThreatMapStore } from '../hooks/useThreatSocket'

function Kpi({ label, value, color }) {
  return (
    <div className="tm-kpi">
      <div className="tm-kpi-label">{label}</div>
      <div className="tm-kpi-value" style={{ color }}>{value ?? 0}</div>
    </div>
  )
}

function TopList({ title, items }) {
  return (
    <div className="tm-toplist">
      <div className="tm-toplist-title">{title}</div>
      {(items || []).slice(0, 4).map((it) => (
        <div key={it.name} className="tm-toplist-row">
          <span>{it.name}</span>
          <span className="tm-mono">{it.count}</span>
        </div>
      ))}
      {!items?.length && <div className="tm-muted">—</div>}
    </div>
  )
}

export default function StatsBar() {
  const { stats, connected, lastUpdate } = useThreatMapStore()
  const ago = lastUpdate ? Math.max(0, Math.round((Date.now() - lastUpdate) / 1000)) : stats?.updated_seconds_ago

  return (
    <div className="tm-stats glass-panel">
      <div className="tm-stats-left">
        <div className="tm-live">
          <span className={`tm-live-dot ${connected ? 'on' : ''}`} />
          {connected ? 'LIVE FEED' : 'RECONNECTING'}
          <span className="tm-muted"> · updated {ago ?? '—'}s ago</span>
        </div>
        <div className="tm-kpi-row">
          <Kpi label="Critical" value={stats?.critical} color={SEVERITY_COLOR.critical} />
          <Kpi label="High" value={stats?.high} color={SEVERITY_COLOR.high} />
          <Kpi label="Medium" value={stats?.medium} color={SEVERITY_COLOR.medium} />
          <Kpi label="Low" value={stats?.low} color={SEVERITY_COLOR.low} />
          <Kpi label="Total" value={stats?.total} color="#f4efe8" />
        </div>
      </div>
      <div className="tm-stats-right">
        <TopList title="Top Countries" items={stats?.top_countries} />
        <TopList title="Top APT / Campaigns" items={stats?.top_apt} />
        <TopList title="Top Malware" items={stats?.top_malware} />
        <TopList title="Top CVE" items={stats?.top_cve} />
      </div>
    </div>
  )
}
