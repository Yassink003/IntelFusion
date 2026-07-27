import { useAuth } from '../../context/AuthContext.jsx'

const NAV_ITEMS = [
  { key: 'dashboard', label: 'Tableau de bord', icon: '◈' },
  { key: 'warroom', label: 'War Room', icon: '⚡' },
  { key: 'analyst', label: 'Analyste', icon: '▦' },
  { key: 'cti', label: 'Threat intel', icon: '▲' },
  { key: 'enrich', label: 'Enrichissement', icon: '⬡' },
  { key: 'osint', label: 'OSINT', icon: '◎' },
  { key: 'experts', label: 'Experts', icon: '◆' },
  { key: 'tickets', label: 'Tickets / SLA', icon: '⚑' },
  { key: 'reverse', label: 'Reverse', icon: '▣' },
  { key: 'alerts', label: 'Alertes', icon: '⚠' },
]

export default function Sidebar({ active, onNavigate }) {
  const { logout } = useAuth()

  return (
    <aside
      className="glass"
      style={{
        width: 232,
        margin: 12,
        borderRadius: 18,
        display: 'flex',
        flexDirection: 'column',
        padding: '22px 14px',
        flexShrink: 0,
      }}
    >
      <div style={{ padding: '4px 10px 22px' }}>
        <div className="brand-mark">VIGIL</div>
        <div style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: 4 }}>
          CTI PLATFORM
        </div>
      </div>

      <nav style={{ display: 'flex', flexDirection: 'column', gap: 3, overflowY: 'auto' }}>
        {NAV_ITEMS.map((item) => {
          const isActive = active === item.key
          return (
            <button
              key={item.key}
              onClick={() => onNavigate(item.key)}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 12,
                textAlign: 'left',
                border: 'none',
                background: isActive ? 'var(--accent-bg)' : 'transparent',
                color: isActive ? 'var(--accent-bright)' : 'var(--text-secondary)',
                padding: '10px 12px',
                borderRadius: 11,
                fontSize: 13,
                fontWeight: isActive ? 600 : 400,
                cursor: 'pointer',
                fontFamily: 'var(--font-sans)',
                boxShadow: isActive ? 'inset 0 0 0 1px var(--border-strong)' : 'none',
                transition: 'all 0.15s ease',
              }}
            >
              <span style={{ fontSize: 12, width: 16, opacity: 0.85 }}>{item.icon}</span>
              {item.label}
            </button>
          )
        })}
      </nav>

      <div style={{ marginTop: 'auto', paddingTop: 16 }}>
        <button onClick={logout} className="btn-ghost" style={{ width: '100%', fontSize: 13 }}>
          Déconnexion
        </button>
      </div>
    </aside>
  )
}
