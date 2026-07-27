import { useState } from 'react'
import ParticleNetwork from '../components/Background/ParticleNetwork.jsx'
import Sidebar from '../components/Layout/Sidebar.jsx'
import Topbar from '../components/Layout/Topbar.jsx'
import ThreatMap from '../components/Dashboard/ThreatMap.jsx'
import StatsCards from '../components/Dashboard/StatsCards.jsx'
import ThreatCharts from '../components/Dashboard/ThreatCharts.jsx'
import CveFeed from '../components/Dashboard/CveFeed.jsx'
import NewsFeed from '../components/Dashboard/NewsFeed.jsx'
import ChatbotPanel, { ChatFab } from '../components/Chatbot/ChatbotPanel.jsx'
import ExpertsPanel from '../components/Experts/ExpertsPanel.jsx'
import CtiPage from './CtiPage.jsx'
import OsintPage from './OsintPage.jsx'
import ReversePage from './ReversePage.jsx'
import AlertsPage from './AlertsPage.jsx'
import AnalystPage from './AnalystPage.jsx'
import EnrichPage from './EnrichPage.jsx'
import TicketsPage from './TicketsPage.jsx'

import WarRoomPage from './WarRoomPage.jsx'

const META = {
  dashboard: { title: 'Tableau de bord', subtitle: 'Vue d\'ensemble CTI · menaces · flux live' },
  warroom: { title: 'War Room Narrative', subtitle: 'Brief live · timeline · rapport board' },
  analyst: { title: 'Poste analyste', subtitle: 'Filtres · watchlists · tags STIX/TAXII' },
  cti: { title: 'Threat intelligence', subtitle: 'CVE NVD · actualités · indicateurs' },
  enrich: { title: 'Enrichissement IOC', subtitle: 'VirusTotal · OTX · MISP · corrélation' },
  osint: { title: 'OSINT', subtitle: 'Sherlock · web · reverse image · dark web simulé' },
  experts: { title: 'Experts', subtitle: 'Consultation · logos métier · escalation' },
  tickets: { title: 'Tickets & SLA', subtitle: 'Incidents · assignation · handoff chatbot' },
  reverse: { title: 'Reverse engineering', subtitle: 'Scan YARA · analyse de fichiers' },
  alerts: { title: 'Alertes', subtitle: 'File d\'attente opérationnelle' },
}

export default function Dashboard() {
  const [active, setActive] = useState('dashboard')
  const [chatOpen, setChatOpen] = useState(false)
  const meta = META[active] || META.dashboard

  return (
    <>
      <ParticleNetwork />
      <div className="app-shell">
        <Sidebar active={active} onNavigate={setActive} />

        <div className="main-column">
          <Topbar title={meta.title} subtitle={meta.subtitle} />

          <div className="content-area">
            {active === 'dashboard' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <StatsCards />
                <ThreatCharts />
                <ThreatMap />
                <div className="grid-2">
                  <CveFeed compact />
                  <NewsFeed limit={8} />
                </div>
              </div>
            )}

            {active === 'warroom' && <WarRoomPage />}
            {active === 'analyst' && <AnalystPage />}
            {active === 'cti' && <CtiPage />}
            {active === 'enrich' && <EnrichPage />}
            {active === 'osint' && <OsintPage />}
            {active === 'experts' && <ExpertsPanel />}
            {active === 'tickets' && <TicketsPage />}
            {active === 'reverse' && <ReversePage />}
            {active === 'alerts' && <AlertsPage />}
          </div>
        </div>

        <ChatbotPanel floating open={chatOpen} onClose={() => setChatOpen(false)} />
        <ChatFab open={chatOpen} onToggle={() => setChatOpen((v) => !v)} />
      </div>
    </>
  )
}
