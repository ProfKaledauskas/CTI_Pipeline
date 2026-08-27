import './TopNav.css'

// Horizontal top navigation. Replaces the old left sidebar — the Dashboard is
// the landing view, so the pipeline status stats that used to live here now
// live on the dashboard itself.
const NAV = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'feed',      label: 'Feed' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'cves',      label: 'CVEs' },
  { id: 'feeds',     label: 'IOC Feeds' },
  { id: 'sources',   label: 'Sources' },
  { id: 'ops',       label: 'Pipeline' },
  { id: 'help',      label: 'Help' },
]

export default function TopNav({ tab, setTab, onAddSource }) {
  return (
    <header className="topnav">
      <div className="topnav-brand" onClick={() => setTab('dashboard')} title="Dashboard">
        <span className="topnav-logo-icon">⚡</span>
        <span className="topnav-logo-text">
          CYBER<span className="topnav-logo-sep">·</span>PIPELINE
        </span>
      </div>

      <nav className="topnav-nav">
        {NAV.map(n => (
          <button
            key={n.id}
            className={`topnav-item ${tab === n.id ? 'active' : ''}`}
            onClick={() => setTab(n.id)}
          >
            <span className="topnav-label">{n.label}</span>
          </button>
        ))}
      </nav>

      <div className="topnav-actions">
        <button className="btn btn-primary" onClick={onAddSource}>+ Add Source</button>
      </div>
    </header>
  )
}
