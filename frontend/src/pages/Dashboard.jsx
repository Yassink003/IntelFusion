import { useEffect, useState } from 'react'
import ParticleNetwork from '../components/Background/ParticleNetwork.jsx'
import Sidebar from '../components/Layout/Sidebar.jsx'
import Topbar from '../components/Layout/Topbar.jsx'
import ThreatMap from '../components/Dashboard/ThreatMap.jsx'
import StatsCards from '../components/Dashboard/StatsCards.jsx'
import ThreatCharts from '../components/Dashboard/ThreatCharts.jsx'
import CveFeed from '../components/Dashboard/CveFeed.jsx'
import NewsFeed from '../components/Dashboard/NewsFeed.jsx'
import ChatbotPanel, { ChatFab } from '../components/Chatbot/ChatbotPanel.jsx'
import CtiPage from './CtiPage.jsx'
import CfiPage from './CfiPage.jsx'
import KnowledgeGraphPage from './KnowledgeGraphPage.jsx'
import AnalystPage from './AnalystPage.jsx'
import ReportsPage from './ReportsPage.jsx'
import SearchPage from './SearchPage.jsx'
import CasesPage from './CasesPage.jsx'
import GlobalThreatMapPage from '../modules/threat-map/index.js'
import MoroccoIntelPage from './MoroccoIntelPage.jsx'
import client from '../api/client'

const META = {
  dashboard: { title: 'Dashboard', subtitle: 'AI Cyber Intelligence Platform' },
  'threat-map': { title: 'Global Cyber Threat Map', subtitle: 'Cyber Command Center · live geointelligence' },
  morocco: { title: 'Maroc National Threat Intelligence', subtitle: 'DGSSI, pertinence stack MA, remédiation loi 05-20' },
  cti: { title: 'Threat Intelligence', subtitle: 'CVE · flux · actualités sécurité' },
  cfi: { title: 'Fraud Intelligence', subtitle: 'Signalement → pipeline → campagne → rapport' },
  graph: { title: 'Correlation & Knowledge Graph', subtitle: 'Moteur de corrélation CTI ↔ CFI' },
  analyst: { title: 'AI Cyber Analyst', subtitle: 'Chatbot d\'analyse conversationnelle' },
  reports: { title: 'Reports', subtitle: 'Rapports d\'investigation & campagnes' },
  search: { title: 'Search', subtitle: 'Recherche unifiée threats · fraudes · campagnes' },
  cases: { title: 'Cases', subtitle: 'Dossiers d\'investigation fraude' },
}

function CfiStatsStrip() {
  const [stats, setStats] = useState(null)
  useEffect(() => {
    client.get('/cfi/stats').then((r) => setStats(r.data)).catch(() => {})
  }, [])
  if (!stats) return null
  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
      {[
        ['Signalements CFI', stats.reports],
        ['Campagnes fraude', stats.campaigns],
        ['Haut risque', stats.high_risk],
      ].map(([label, value]) => (
        <div key={label} className="card">
          <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 8 }}>{label}</div>
          <div style={{ fontFamily: 'var(--font-mono)', fontSize: 26, fontWeight: 600 }}>{value}</div>
        </div>
      ))}
    </div>
  )
}

export default function Dashboard() {
  const [active, setActive] = useState('dashboard')
  const [chatOpen, setChatOpen] = useState(false)
  const meta = META[active] || META.dashboard

  function navigate(key) {
    setActive(key)
    if (key === 'analyst') setChatOpen(false)
  }

  return (
    <>
      <ParticleNetwork />
      <div className="app-shell">
        <Sidebar active={active} onNavigate={navigate} />

        <div className="main-column">
          <Topbar title={meta.title} subtitle={meta.subtitle} />

          <div className="content-area">
            {active === 'dashboard' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <CfiStatsStrip />
                <StatsCards />
                <ThreatCharts />
                <div style={{ position: 'relative' }}>
                  <ThreatMap />
                  <button
                    type="button"
                    className="btn"
                    onClick={() => navigate('threat-map')}
                    style={{ position: 'absolute', top: 16, right: 16, zIndex: 4, fontSize: 12 }}
                  >
                    Open Command Center →
                  </button>
                </div>
                <div className="grid-2">
                  <CveFeed compact />
                  <NewsFeed limit={8} />
                </div>
              </div>
            )}

            {active === 'threat-map' && <GlobalThreatMapPage />}
            {active === 'morocco' && <MoroccoIntelPage />}
            {active === 'cti' && <CtiPage />}
            {active === 'cfi' && <CfiPage />}
            {active === 'graph' && <KnowledgeGraphPage />}
            {active === 'analyst' && <AnalystPage />}
            {active === 'reports' && <ReportsPage />}
            {active === 'search' && <SearchPage onNavigate={navigate} />}
            {active === 'cases' && <CasesPage onNavigate={navigate} />}
          </div>
        </div>

        {active !== 'analyst' && (
          <>
            <ChatbotPanel floating open={chatOpen} onClose={() => setChatOpen(false)} />
            <ChatFab open={chatOpen} onToggle={() => setChatOpen((v) => !v)} />
          </>
        )}
      </div>
    </>
  )
}
