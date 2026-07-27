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
      }}
    >
      <div>
        <h1 style={{ fontSize: 20, fontWeight: 500, margin: 0 }}>{title}</h1>
        {subtitle && (
          <p style={{ margin: '2px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>{subtitle}</p>
        )}
      </div>
      <div className="pill">
        <span className="pill-dot" />
        Flux temps réel
      </div>
    </header>
  )
}
