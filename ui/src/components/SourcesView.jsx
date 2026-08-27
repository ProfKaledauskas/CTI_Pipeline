import { useState, useEffect, useRef, useCallback } from 'react'
import './SourcesView.css'

function timeAgo(isoStr) {
  if (!isoStr) return '—'
  const diff = (Date.now() - new Date(isoStr)) / 1000
  if (diff < 60) return `${Math.round(diff)}s ago`
  if (diff < 3600) return `${Math.round(diff / 60)}m ago`
  if (diff < 86400) return `${Math.round(diff / 3600)}h ago`
  return `${Math.round(diff / 86400)}d ago`
}

const DISC_MIN = 80
const DISC_MAX = 600
const DISC_DEFAULT = 220

export default function SourcesView({ onStatsChange }) {
  const [sources, setSources] = useState([])
  const [loading, setLoading] = useState(true)
  const [discovered, setDiscovered] = useState([])
  const [discHeight, setDiscHeight] = useState(DISC_DEFAULT)
  const dragging = useRef(false)
  const startY = useRef(0)
  const startH = useRef(0)

  const load = async () => {
    setLoading(true)
    try {
      const r = await fetch('/api/sources')
      if (r.ok) setSources(await r.json())
    } catch {}
    setLoading(false)
    loadDiscovered()
  }

  const loadDiscovered = async () => {
    try {
      const r = await fetch('/api/sources/discovered?limit=100')
      if (r.ok) setDiscovered(await r.json())
    } catch {}
  }

  useEffect(() => { load() }, [])

  const onDragStart = useCallback((e) => {
    dragging.current = true
    startY.current = e.clientY
    startH.current = discHeight
    document.body.style.cursor = 'ns-resize'
    document.body.style.userSelect = 'none'
  }, [discHeight])

  useEffect(() => {
    const onMove = (e) => {
      if (!dragging.current) return
      const delta = startY.current - e.clientY
      setDiscHeight(Math.min(DISC_MAX, Math.max(DISC_MIN, startH.current + delta)))
    }
    const onUp = () => {
      dragging.current = false
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }
    window.addEventListener('mousemove', onMove)
    window.addEventListener('mouseup', onUp)
    return () => {
      window.removeEventListener('mousemove', onMove)
      window.removeEventListener('mouseup', onUp)
    }
  }, [])

  const setPriority = async (id, val) => {
    await fetch(`/api/sources/${id}/priority?priority=${val}`, { method: 'PATCH' })
  }

  const deleteSource = async (id, name) => {
    if (!confirm(`Remove "${name}" and its endpoints?\n\nArticles already ingested will NOT be deleted.`)) return
    await fetch(`/api/sources/${id}`, { method: 'DELETE' })
    load(); onStatsChange()
  }

  const addDiscovered = async (domain, url) => {
    try {
      const r = await fetch('/api/sources', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, name: domain }),
      })
      const data = await r.json()
      if (!r.ok) { alert(data.detail || 'Failed.'); return }
      load(); onStatsChange()
    } catch (err) { alert('Network error: ' + err.message) }
  }

  if (loading) return <div className="sources-loading"><span className="spinner" /></div>

  return (
    <div className="sources-shell">
      <div className="sources-header">
        <div>
          <h2 className="intel-title">Sources</h2>
          <p className="intel-sub">Tracked feeds and sites, their ingestion health, and domains discovered in articles.</p>
        </div>
        <div className="sources-header-actions">
          <span className="sources-count">{sources.length} source{sources.length !== 1 ? 's' : ''}</span>
          <button className="btn feed-refresh-btn" onClick={load}>↻ Refresh</button>
        </div>
      </div>

      <div className="sources-table-wrap">
        <table className="sources-table">
          <thead>
            <tr>
              <th>Source</th>
              <th className="num">Priority</th>
              <th className="num">Total</th>
              <th className="num">Enriched</th>
              <th className="num">Errors</th>
              <th className="num">Filtered</th>
              <th>Feed Health</th>
              <th>Latest</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {sources.map(s => {
              let health
              if (!s.feed_count) health = <span className="health health-none">no feed</span>
              else if (s.feed_last_error) health = <span className="health health-err" title={s.feed_last_error}>error</span>
              else if (s.feed_last_success_at) health = <span className="health health-ok">ok · {timeAgo(s.feed_last_success_at)}</span>
              else health = <span className="health health-none">pending</span>

              return (
                <tr key={s.id}>
                  <td>
                    <div className="src-name">{s.name || s.domain}</div>
                    <a className="src-domain" href={s.base_url} target="_blank" rel="noopener">{s.domain}</a>
                  </td>
                  <td className="num">
                    <select className="priority-sel" defaultValue={s.priority ?? 5} onChange={e => setPriority(s.id, e.target.value)}>
                      {[1,2,3,4,5,6,7,8,9,10].map(n => <option key={n} value={n}>{n}</option>)}
                    </select>
                  </td>
                  <td className="num">{(s.article_count || 0).toLocaleString()}</td>
                  <td className="num" style={{ color: 'var(--green)' }}>{(s.enriched_count || 0).toLocaleString()}</td>
                  <td className="num" style={{ color: s.error_count ? 'var(--red)' : 'var(--text3)' }}>{s.error_count || 0}</td>
                  <td className="num" style={{ color: 'var(--text3)' }}>{(s.filtered_count || 0).toLocaleString()}</td>
                  <td>{health}</td>
                  <td className="date-cell">
                    {s.latest_article_at ? new Date(s.latest_article_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : '—'}
                  </td>
                  <td>
                    <button className="btn btn-danger-hover" title="Remove source"
                      onClick={() => deleteSource(s.id, s.name || s.domain)}>✕</button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      {discovered.length > 0 && (
        <>
          <div className="resize-handle" onMouseDown={onDragStart} title="Drag to resize" />
          <div className="discovered-panel" style={{ height: discHeight }}>
            <div className="discovered-header">
              <span className="discovered-title">Discovered Domains</span>
              <span className="discovered-sub">External domains cited in enriched articles — not yet tracked</span>
            </div>
            <div className="discovered-list">
              {discovered.map(d => (
                <div key={d.domain} className="discovered-row">
                  <span className="disc-domain">{d.domain}</span>
                  <span className="disc-count">{d.citation_count} citation{d.citation_count !== 1 ? 's' : ''}</span>
                  <a className="disc-link" href={d.example_url} target="_blank" rel="noopener">{d.example_anchor || d.example_url}</a>
                  <button className="btn btn-primary disc-add"
                    onClick={() => addDiscovered(d.domain, `https://${d.domain}`)}>+ Add</button>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  )
}
