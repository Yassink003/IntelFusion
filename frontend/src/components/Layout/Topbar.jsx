import BrandLogo from '../BrandLogo.jsx'
import ThemeToggle from '../ThemeToggle.jsx'

export default function Topbar({ title, subtitle }) {
  return (
    <header
      style={{
        height: 64,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        padding: '0 28px 0 8px',
        flexShrink: 0,
        gap: 16,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 14, minWidth: 0 }}>
        <BrandLogo
          variant="mark"
          style={{ height: 36, maxWidth: 120, flexShrink: 0, opacity: 0.95 }}
        />
        <div style={{ width: 1, height: 28, background: 'var(--border)', flexShrink: 0 }} />
        <div style={{ minWidth: 0 }}>
          <h1 style={{ fontSize: 18, fontWeight: 500, margin: 0 }}>{title}</h1>
          {subtitle && (
            <p style={{ margin: '2px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>{subtitle}</p>
          )}
        </div>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexShrink: 0 }}>
        <ThemeToggle compact />
        <div className="pill">
          <span className="pill-dot" />
          Flux temps réel
        </div>
      </div>
    </header>
  )
}
