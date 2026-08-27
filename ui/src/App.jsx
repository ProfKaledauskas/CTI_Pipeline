import { useState, useEffect, useCallback, lazy, Suspense } from 'react'
import TopNav from './components/TopNav.jsx'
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
  const [tab, setTab] = useState('dashboard')
  const [taxonomy, setTaxonomy] = useState({ countries: [], sectors: [], groups: [], topics: [] })
  const [showAddSource, setShowAddSource] = useState(false)
  const [sourceAdded, setSourceAdded] = useState(0)
  // A view can ask another view to open a specific record on its next mount
  // (e.g. an article's "Appears in Incidents" → that incident). Cleared on any
  // normal nav so nothing re-opens unexpectedly.
  const [feedTarget, setFeedTarget] = useState(null)
  const [incidentTarget, setIncidentTarget] = useState(null)

  const navTo = useCallback((id) => {
    setFeedTarget(null); setIncidentTarget(null); setTab(id)
  }, [])
  const openArticle = useCallback((id) => { setFeedTarget(id); setTab('feed') }, [])
  const openIncident = useCallback((id) => { setIncidentTarget(id); setTab('incidents') }, [])

  // The Dashboard reloads /api/stats every time it mounts, so views no longer
  // need to push status changes anywhere global — this stays as a stable hook
  // point for the few callers that expect a callback.
  const onStatsChange = useCallback(() => {}, [])

  useEffect(() => {
    fetch('/api/taxonomy')
      .then(r => r.ok ? r.json() : null)
      .then(d => { if (d) setTaxonomy(d) })
      .catch(() => {})
  }, [])

  return (
    <div className="app-shell">
      <TopNav
        tab={tab}
        setTab={navTo}
        onAddSource={() => setShowAddSource(true)}
      />

      <main className="app-main">
        {tab === 'dashboard' && (
          <Suspense fallback={<div className="dash-loading"><span className="spinner" /></div>}>
            <DashboardView onNavigateFeed={() => navTo('feed')} />
          </Suspense>
        )}
        {tab === 'feed' && (
          <FeedView taxonomy={taxonomy} onStatsChange={onStatsChange} openArticleId={feedTarget} onOpenIncident={openIncident} />
        )}
        {tab === 'cves' && <CvesView />}
        {tab === 'feeds' && <FeedsView />}
        {tab === 'incidents' && <IncidentsView onOpenArticle={openArticle} openIncidentId={incidentTarget} />}
        {tab === 'sources' && (
          <SourcesView key={sourceAdded} onStatsChange={onStatsChange} />
        )}
        {tab === 'ops' && (
          <OpsView onStatsChange={onStatsChange} />
        )}
        {tab === 'help' && <HelpView />}
      </main>

      {showAddSource && (
        <AddSourceModal
          onClose={() => setShowAddSource(false)}
          onAdded={() => { setSourceAdded(n => n + 1) }}
        />
      )}
    </div>
  )
}
