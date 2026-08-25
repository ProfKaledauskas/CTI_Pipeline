import './Sidebar.css'

const NAV = [
  { id: 'feed',      icon: '⚡', label: 'Feed' },
  { id: 'cves',      icon: '🛡', label: 'CVEs' },
  { id: 'feeds',     icon: '🗃', label: 'IOC Feeds' },
  { id: 'incidents', icon: '🎯', label: 'Incidents' },
  { id: 'sources',   icon: '📡', label: 'Sources' },
  { id: 'ops',       icon: '⚙️',  label: 'Pipeline' },
  { id: 'dashboard', icon: '📊', label: 'Dashboard' },
  { id: 'help',      icon: '?',  label: 'Help' },
]

export default function Sidebar({ tab, setTab, stats, onAddSource, onRefreshStats, collapsed, onToggle }) {
  return (
    <aside className={`sidebar ${collapsed ? 'sidebar-collapsed' : ''}`}>
      <div className="sidebar-logo">
        {!collapsed && (
          <>
            <span className="sidebar-logo-icon">⚡</span>
            <span className="sidebar-logo-text">CYBER<br/>PIPELINE</span>
          </>
        )}
        <button className="sidebar-toggle" onClick={onToggle} title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>
          {collapsed ? '›' : '‹'}
        </button>
      </div>

      <nav className="sidebar-nav">
        {NAV.map(n => (
          <button
            key={n.id}
            className={`nav-item ${tab === n.id ? 'active' : ''}`}
            onClick={() => setTab(n.id)}
            title={collapsed ? n.label : undefined}
          >
            <span className="nav-icon">{n.icon}</span>
            {!collapsed && <span className="nav-label">{n.label}</span>}
            {!collapsed && n.id === 'feed' && stats && (
              <span className="nav-badge">{(stats.enriched ?? 0).toLocaleString()}</span>
            )}
          </button>
        ))}
      </nav>

      {!collapsed && stats && (
        <div className="sidebar-stats">
          <div className="stats-header">
            <span className="stats-header-label">Stats</span>
            <button className="stats-refresh-btn" onClick={onRefreshStats} title="Refresh stats">↻</button>
          </div>
          <div className="stats-row">
            <span className="stats-dot dot-enriched" />
            <span className="stats-key">Enriched</span>
            <span className="stats-val">{(stats.enriched ?? 0).toLocaleString()}</span>
          </div>
          <div className="stats-row">
            <span className="stats-dot dot-discovered" />
            <span className="stats-key">Discovered</span>
            <span className="stats-val">{(stats.discovered ?? 0).toLocaleString()}</span>
          </div>
          <div className="stats-row">
            <span className="stats-dot dot-error" />
            <span className="stats-key">Errors</span>
            <span className="stats-val">{(stats.error ?? 0).toLocaleString()}</span>
          </div>
          <div className="stats-row">
            <span className="stats-dot dot-filtered" />
            <span className="stats-key">Filtered</span>
            <span className="stats-val">{(stats.filtered ?? 0).toLocaleString()}</span>
          </div>
          <div className="stats-row">
            <span className="stats-dot dot-outdated" />
            <span className="stats-key">Outdated</span>
            <span className="stats-val">{(stats.outdated ?? 0).toLocaleString()}</span>
          </div>
          <div className="stats-row">
            <span className="stats-dot" style={{ background: 'var(--purple)' }} />
            <span className="stats-key">Labeled</span>
            <span className="stats-val">{(stats.labeled ?? 0).toLocaleString()}</span>
          </div>
          <div className="stats-row stats-row-total">
            <span className="stats-key">Total</span>
            <span className="stats-val">{(stats.total ?? 0).toLocaleString()}</span>
          </div>
        </div>
      )}

      <div className="sidebar-footer">
        {collapsed ? (
          <button className="btn btn-primary sidebar-add-btn-icon" onClick={onAddSource} title="Add Source">+</button>
        ) : (
          <button className="btn btn-primary sidebar-add-btn" onClick={onAddSource}>+ Add Source</button>
        )}
      </div>
    </aside>
  )
}
