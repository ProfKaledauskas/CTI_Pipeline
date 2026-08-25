import { useState, useEffect, useCallback, lazy, Suspense } from 'react'
import Sidebar from './components/Sidebar.jsx'
import FeedView from './components/FeedView.jsx'
import CvesView from './components/CvesView.jsx'
import FeedsView from './components/FeedsView.jsx'
import IncidentsView from './components/IncidentsView.jsx'
import SourcesView from './components/SourcesView.jsx'
import OpsView from './components/OpsView.jsx'
import HelpView from './components/HelpView.jsx'
import AddSourceModal from './components/AddSourceModal.jsx'
import './App.css'

const DashboardView = lazy(() => import('./components/DashboardView.jsx'))

export default function App() {
  const [tab, setTab] = useState('feed')
  const [stats, setStats] = useState(null)
  const [taxonomy, setTaxonomy] = useState({ countries: [], sectors: [], groups: [], topics: [] })
  const [showAddSource, setShowAddSource] = useState(false)
  const [sourceAdded, setSourceAdded] = useState(0)
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)

  const loadStats = useCallback(async () => {
    try {
      const r = await fetch('/api/stats')
      if (r.ok) setStats(await r.json())
    } catch {}
  }, [])

  useEffect(() => {
    loadStats()
    fetch('/api/taxonomy').then(r => r.ok ? r.json() : null).then(d => { if (d) setTaxonomy(d) }).catch(() => {})
  }, [])

  return (
    <div className="app-shell">
      <Sidebar
        tab={tab}
        setTab={setTab}
        stats={stats}
        onAddSource={() => setShowAddSource(true)}
        onRefreshStats={loadStats}
        collapsed={sidebarCollapsed}
        onToggle={() => setSidebarCollapsed(c => !c)}
      />

      <main className="app-main">
        {tab === 'feed' && (
          <FeedView taxonomy={taxonomy} onStatsChange={loadStats} />
        )}
        {tab === 'cves' && <CvesView />}
        {tab === 'feeds' && <FeedsView />}
        {tab === 'incidents' && <IncidentsView />}
        {tab === 'sources' && (
          <SourcesView key={sourceAdded} onStatsChange={loadStats} />
        )}
        {tab === 'ops' && (
          <OpsView onStatsChange={loadStats} />
        )}
        {tab === 'dashboard' && (
          <Suspense fallback={<div className="dash-loading"><span className="spinner" /></div>}>
            <DashboardView onNavigateFeed={() => setTab('feed')} />
          </Suspense>
        )}
        {tab === 'help' && <HelpView />}
      </main>

      {showAddSource && (
        <AddSourceModal
          onClose={() => setShowAddSource(false)}
          onAdded={() => { setSourceAdded(n => n + 1); loadStats(); }}
        />
      )}
    </div>
  )
}
