import { useAuth } from '../../context/AuthContext.jsx'
import BrandLogo from '../BrandLogo.jsx'
import ThemeToggle from '../ThemeToggle.jsx'

const SECTIONS = [
  {
    id: 'core',
    items: [
      { key: 'dashboard', label: 'Dashboard', icon: '◈' },
      { key: 'threat-map', label: 'Global Threat Map', icon: '◉' },
      { key: 'morocco', label: 'Maroc Threat Intel', icon: '✦' },
    ],
  },
  {
    id: 'intelligence',
    title: 'Intelligence',
    items: [
      { key: 'cti', label: 'Threat Intelligence', icon: '◎' },
      { key: 'cfi', label: 'Fraud Intelligence', icon: '⬡' },
    ],
  },
  {
    id: 'engine',
    title: 'Engine',
    items: [{ key: 'graph', label: 'Correlation & Knowledge Graph', icon: '✧' }],
  },
  {
    id: 'analyst',
    title: 'Analyst',
    items: [{ key: 'analyst', label: 'AI Cyber Analyst', icon: '✦' }],
  },
  {
    id: 'workspace',
    title: 'Workspace',
    items: [
      { key: 'reports', label: 'Reports', icon: '▤' },
      { key: 'search', label: 'Search', icon: '⌕' },
      { key: 'cases', label: 'Cases', icon: '▣' },
    ],
  },
]

export default function Sidebar({ active, onNavigate }) {
  const { logout } = useAuth()

  return (
    <aside
      className="glass"
      style={{
        width: 248,
        margin: 12,
        borderRadius: 18,
        display: 'flex',
        flexDirection: 'column',
        padding: '22px 14px',
        flexShrink: 0,
      }}
    >
      <div style={{ padding: '2px 6px 20px' }}>
        <BrandLogo variant="compact" style={{ height: 64, maxWidth: 200 }} />
        <div style={{ fontSize: 10, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: 6, lineHeight: 1.35, letterSpacing: '0.04em' }}>
          AI Cyber Intelligence
        </div>
      </div>

      <nav style={{ display: 'flex', flexDirection: 'column', gap: 14, overflowY: 'auto', flex: 1 }}>
        {SECTIONS.map((section) => (
          <div key={section.id}>
            {section.title && (
              <div
                style={{
                  fontSize: 10,
                  letterSpacing: '0.12em',
                  textTransform: 'uppercase',
                  color: 'var(--text-muted)',
                  padding: '0 12px 6px',
                  fontFamily: 'var(--font-mono)',
                }}
              >
                {section.title}
              </div>
            )}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              {section.items.map((item) => {
                const isActive = active === item.key
                return (
                  <button
                    key={item.key}
                    onClick={() => onNavigate(item.key)}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 10,
                      textAlign: 'left',
                      border: 'none',
                      background: isActive ? 'var(--accent-bg)' : 'transparent',
                      color: isActive ? 'var(--accent-bright)' : 'var(--text-secondary)',
                      padding: '9px 12px',
                      borderRadius: 11,
                      fontSize: 12.5,
                      fontWeight: isActive ? 600 : 400,
                      cursor: 'pointer',
                      fontFamily: 'var(--font-sans)',
                      boxShadow: isActive ? 'inset 0 0 0 1px var(--border-strong)' : 'none',
                      transition: 'all 0.15s ease',
                      lineHeight: 1.3,
                    }}
                  >
                    <span style={{ fontSize: 11, width: 14, opacity: 0.85, flexShrink: 0 }}>{item.icon}</span>
                    {item.label}
                  </button>
                )
              })}
            </div>
          </div>
        ))}
      </nav>

      <div style={{ marginTop: 'auto', paddingTop: 16, display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0 4px' }}>
          <span style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>Thème</span>
          <ThemeToggle compact />
        </div>
        <button onClick={logout} className="btn-ghost" style={{ width: '100%', fontSize: 13 }}>
          Déconnexion
        </button>
      </div>
    </aside>
  )
}
