/** Emblèmes SVG distinctifs par spécialité expert. */
const ICONS = {
  radar: (
    <g fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round">
      <circle cx="16" cy="16" r="10" opacity="0.35" />
      <circle cx="16" cy="16" r="6" opacity="0.55" />
      <circle cx="16" cy="16" r="2" fill="currentColor" stroke="none" />
      <path d="M16 16 L24 10" />
      <path d="M6 22 Q16 10 26 18" opacity="0.5" />
    </g>
  ),
  bug: (
    <g fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round">
      <ellipse cx="16" cy="17" rx="6" ry="7" />
      <path d="M16 10 V7 M10 12 L7 9 M22 12 L25 9 M10 17 H6 M22 17 H26 M10 22 L7 25 M22 22 L25 25" />
      <path d="M13 14 H19" />
    </g>
  ),
  siren: (
    <g fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <path d="M10 20 H22 L20 12 A4 4 0 0 0 12 12 Z" fill="currentColor" opacity="0.25" />
      <path d="M10 20 H22 L20 12 A4 4 0 0 0 12 12 Z" />
      <path d="M8 22 H24" />
      <path d="M16 8 V6 M11 9 L9 7 M21 9 L23 7" opacity="0.7" />
    </g>
  ),
  cloud: (
    <g fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <path d="M10 20 H22 A4 4 0 0 0 22 12 A5.5 5.5 0 0 0 12 11 A4 4 0 0 0 10 20 Z" fill="currentColor" opacity="0.2" />
      <path d="M10 20 H22 A4 4 0 0 0 22 12 A5.5 5.5 0 0 0 12 11 A4 4 0 0 0 10 20 Z" />
      <path d="M14 16 H20 M14 18.5 H18" opacity="0.7" />
    </g>
  ),
  eye: (
    <g fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round">
      <path d="M4 16 Q16 6 28 16 Q16 26 4 16 Z" fill="currentColor" opacity="0.15" />
      <path d="M4 16 Q16 6 28 16 Q16 26 4 16 Z" />
      <circle cx="16" cy="16" r="3.5" fill="currentColor" stroke="none" />
    </g>
  ),
  sword: (
    <g fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      <path d="M18 6 L22 10 L14 18 L10 14 Z" fill="currentColor" opacity="0.2" />
      <path d="M18 6 L22 10 L14 18 L10 14 Z" />
      <path d="M9 15 L7 21 L13 19" />
      <path d="M8 20 L6 26" />
    </g>
  ),
  shield: (
    <g fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round">
      <path d="M16 5 L26 9 V16 C26 22 16 27 16 27 C16 27 6 22 6 16 V9 Z" fill="currentColor" opacity="0.2" />
      <path d="M16 5 L26 9 V16 C26 22 16 27 16 27 C16 27 6 22 6 16 V9 Z" />
      <path d="M12 16 L15 19 L21 12" />
    </g>
  ),
}

export default function ExpertAvatar({ logoKey = 'shield', color = '#e8914a', name = '', size = 48 }) {
  const icon = ICONS[logoKey] || ICONS.shield
  const initials = name.split(' ').map((p) => p[0]).slice(0, 2).join('')

  return (
    <div style={{ position: 'relative', width: size, height: size, flexShrink: 0 }}>
      <svg
        width={size}
        height={size}
        viewBox="0 0 32 32"
        style={{
          borderRadius: 14,
          background: `linear-gradient(145deg, ${color}33, ${color}11)`,
          boxShadow: `0 0 0 1px ${color}55, 0 8px 20px ${color}22`,
          color,
          display: 'block',
        }}
      >
        <defs>
          <radialGradient id={`g-${logoKey}`} cx="30%" cy="25%" r="70%">
            <stop offset="0%" stopColor={color} stopOpacity="0.35" />
            <stop offset="100%" stopColor={color} stopOpacity="0" />
          </radialGradient>
        </defs>
        <rect width="32" height="32" rx="10" fill={`url(#g-${logoKey})`} />
        {icon}
      </svg>
      {size >= 44 && (
        <span style={{
          position: 'absolute',
          right: -2,
          bottom: -2,
          fontSize: 9,
          fontFamily: 'var(--font-mono)',
          background: '#12141c',
          border: `1px solid ${color}66`,
          color: color,
          borderRadius: 6,
          padding: '1px 4px',
          lineHeight: 1.2,
        }}>
          {initials}
        </span>
      )}
    </div>
  )
}
