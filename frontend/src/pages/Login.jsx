import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext.jsx'
import ParticleNetwork from '../components/Background/ParticleNetwork.jsx'
import BrandLogo from '../components/BrandLogo.jsx'
import ThemeToggle from '../components/ThemeToggle.jsx'
import client from '../api/client.js'

export default function Login() {
  const [mode, setMode] = useState('login')
  const [email, setEmail] = useState('admin@intelfusion.local')
  const [password, setPassword] = useState('fusion123')
  const [fullName, setFullName] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const { login } = useAuth()
  const navigate = useNavigate()

  async function handleSubmit(e) {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      if (mode === 'register') {
        await client.post('/auth/register', { email, password, full_name: fullName || 'Analyste' })
      }
      await login(email, password)
      navigate('/')
    } catch (err) {
      setError(err.response?.data?.detail || 'Identifiants invalides ou serveur indisponible.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <ParticleNetwork />
      <div
        style={{
          height: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          position: 'relative',
          zIndex: 1,
          padding: 24,
        }}
      >
        <div style={{ position: 'absolute', top: 20, right: 24, zIndex: 2 }}>
          <ThemeToggle />
        </div>
        <form
          onSubmit={handleSubmit}
          className="glass fade-in"
          style={{
            width: 420,
            padding: '36px 32px 32px',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
          }}
        >
          <BrandLogo variant="hero" style={{ height: 140, maxWidth: 300, marginBottom: 8 }} />
          <p
            style={{
              fontFamily: 'var(--font-mono)',
              fontSize: 11,
              letterSpacing: '0.14em',
              textTransform: 'uppercase',
              color: 'var(--text-muted)',
              margin: '0 0 20px',
              textAlign: 'center',
            }}
          >
            Cyber Threat &amp; Fraud Intelligence
          </p>
          <p
            style={{
              color: 'var(--text-secondary)',
              fontSize: 13,
              margin: '0 0 24px',
              lineHeight: 1.5,
              textAlign: 'center',
            }}
          >
            Intelligence, réponse et évaluation des risques — plateforme CTI opérationnelle.
          </p>

          <div style={{ display: 'flex', gap: 8, marginBottom: 18, width: '100%' }}>
            <button
              type="button"
              className={mode === 'login' ? 'btn' : 'btn-ghost'}
              style={{ flex: 1, boxShadow: mode === 'login' ? undefined : 'none' }}
              onClick={() => setMode('login')}
            >
              Connexion
            </button>
            <button
              type="button"
              className={mode === 'register' ? 'btn' : 'btn-ghost'}
              style={{ flex: 1, boxShadow: mode === 'register' ? undefined : 'none' }}
              onClick={() => setMode('register')}
            >
              Inscription
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginBottom: 16, width: '100%' }}>
            {mode === 'register' && (
              <input
                placeholder="Nom complet"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
              />
            )}
            <input
              type="email"
              placeholder="Adresse email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <input
              type="password"
              placeholder="Mot de passe"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          {error && (
            <p style={{ color: 'var(--critical)', fontSize: 13, width: '100%' }}>
              {typeof error === 'string' ? error : JSON.stringify(error)}
            </p>
          )}
          <button type="submit" className="btn" style={{ width: '100%' }} disabled={loading}>
            {loading ? '…' : mode === 'login' ? 'Entrer' : 'Créer le compte'}
          </button>
          <p
            style={{
              fontSize: 11,
              color: 'var(--text-muted)',
              marginTop: 16,
              fontFamily: 'var(--font-mono)',
              textAlign: 'center',
            }}
          >
            Démo : admin@intelfusion.local / fusion123
          </p>
        </form>
      </div>
    </>
  )
}
