import { useEffect, useState } from 'react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import client from '../../api/client'

const SEVERITY_COLORS = {
  critical: '#e0524a',
  high: '#e8914a',
  medium: '#e0a33f',
  low: '#6fae5c',
  unknown: '#5e5a54',
}

const TOOLTIP_STYLE = {
  background: '#12141c',
  border: '1px solid rgba(255,255,255,0.08)',
  borderRadius: 10,
  fontSize: 12,
}

export default function ThreatCharts() {
  const [data, setData] = useState({ by_severity: [], timeline: [], by_source: [] })

  useEffect(() => {
    client.get('/dashboard/charts').then((res) => setData(res.data)).catch(() => {})
    const id = setInterval(() => {
      client.get('/dashboard/charts').then((res) => setData(res.data)).catch(() => {})
    }, 30000)
    return () => clearInterval(id)
  }, [])

  return (
    <div className="grid-3 fade-in">
      <div className="card" style={{ minHeight: 260 }}>
        <div className="section-title">Sévérité</div>
        <ResponsiveContainer width="100%" height={190}>
          <PieChart>
            <Pie
              data={data.by_severity}
              dataKey="value"
              nameKey="name"
              innerRadius={48}
              outerRadius={72}
              paddingAngle={3}
              stroke="none"
            >
              {data.by_severity.map((entry) => (
                <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#5e5a54'} />
              ))}
            </Pie>
            <Tooltip contentStyle={TOOLTIP_STYLE} />
          </PieChart>
        </ResponsiveContainer>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, justifyContent: 'center' }}>
          {data.by_severity.map((s) => (
            <span key={s.name} style={{ fontSize: 11, color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: 5 }}>
              <span style={{ width: 7, height: 7, borderRadius: 2, background: SEVERITY_COLORS[s.name] || '#5e5a54' }} />
              {s.name} ({s.value})
            </span>
          ))}
        </div>
      </div>

      <div className="card" style={{ minHeight: 260 }}>
        <div className="section-title">Activité 7 jours</div>
        <ResponsiveContainer width="100%" height={200}>
          <AreaChart data={data.timeline}>
            <defs>
              <linearGradient id="gTotal" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#e8914a" stopOpacity={0.45} />
                <stop offset="100%" stopColor="#e8914a" stopOpacity={0} />
              </linearGradient>
            </defs>
            <XAxis dataKey="day" tick={{ fill: '#9a948a', fontSize: 11 }} axisLine={false} tickLine={false} />
            <YAxis tick={{ fill: '#5e5a54', fontSize: 11 }} axisLine={false} tickLine={false} width={28} />
            <Tooltip contentStyle={TOOLTIP_STYLE} />
            <Area type="monotone" dataKey="total" stroke="#e8914a" fill="url(#gTotal)" strokeWidth={2} />
            <Area type="monotone" dataKey="critical" stroke="#e0524a" fill="transparent" strokeWidth={1.5} strokeDasharray="4 3" />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      <div className="card" style={{ minHeight: 260 }}>
        <div className="section-title">Sources CTI</div>
        <ResponsiveContainer width="100%" height={200}>
          <BarChart data={data.by_source}>
            <XAxis dataKey="name" tick={{ fill: '#9a948a', fontSize: 11 }} axisLine={false} tickLine={false} />
            <YAxis tick={{ fill: '#5e5a54', fontSize: 11 }} axisLine={false} tickLine={false} width={28} />
            <Tooltip contentStyle={TOOLTIP_STYLE} />
            <Bar dataKey="value" radius={[8, 8, 4, 4]} fill="#3dbaa0" />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}
