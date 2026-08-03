import ChatbotPanel from '../components/Chatbot/ChatbotPanel.jsx'

export default function AnalystPage() {
  return (
    <div className="card" style={{ padding: 0, height: 'calc(100vh - 140px)', minHeight: 520, overflow: 'hidden' }}>
      <div style={{
        padding: '16px 18px',
        borderBottom: '1px solid var(--border)',
        background: 'linear-gradient(90deg, rgba(232,145,74,0.08), transparent)',
      }}
      >
        <div style={{ fontFamily: 'var(--font-display)', fontSize: 22 }}>AI Cyber Analyst</div>
        <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
          Couche d&apos;analyse conversationnelle — CTI, CFI, corrélation et playbooks.
        </div>
      </div>
      <div style={{ height: 'calc(100% - 72px)' }}>
        <ChatbotPanel embedded />
      </div>
    </div>
  )
}
