import { useTheme } from '../context/ThemeContext.jsx'

/**
 * Signature visuelle IntelFusion — logo officiel (vortex + wordmark).
 * variants: full | compact | mark | hero
 */
const LOGO_SRC = '/intelfusion-logo.png'

const SIZES = {
  full: { height: 120, maxWidth: 280 },
  compact: { height: 52, maxWidth: 180 },
  mark: { height: 40, maxWidth: 140 },
  hero: { height: 168, maxWidth: 360 },
}

export default function BrandLogo({
  variant = 'compact',
  alt = 'IntelFusion',
  style = {},
  className = '',
}) {
  const { isDark } = useTheme()
  const size = SIZES[variant] || SIZES.compact

  const img = (
    <img
      src={LOGO_SRC}
      alt={alt}
      className={className}
      draggable={false}
      style={{
        display: 'block',
        height: size.height,
        width: 'auto',
        maxWidth: size.maxWidth,
        objectFit: 'contain',
        userSelect: 'none',
        ...style,
      }}
    />
  )

  // Texte blanc du logo : fond navy léger en thème clair
  if (!isDark) {
    return (
      <div
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: variant === 'hero' ? '12px 16px' : variant === 'mark' ? '4px 8px' : '6px 10px',
          borderRadius: variant === 'hero' ? 18 : 12,
          background: '#061321',
          boxShadow: '0 4px 14px rgba(15, 40, 70, 0.12)',
        }}
      >
        {img}
      </div>
    )
  }

  return img
}
