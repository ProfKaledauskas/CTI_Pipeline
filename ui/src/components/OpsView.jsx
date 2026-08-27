import { useState, useEffect, useRef, useCallback } from 'react'
import './OpsView.css'

export default function OpsView({ onStatsChange }) {
  const [status, setStatus] = useState({ status: 'idle' })
  const [logs, setLogs] = useState([])
  const [logFilter, setLogFilter] = useState('all')
  const [sources, setSources] = useState([])
  const [singleSource, setSingleSource] = useState('')
  const pollRef = useRef(null)
  const logBoxRef = useRef(null)
  const logIndexRef = useRef(0)

  const loadSources = async () => {
    try {
      const r = await fetch('/api/sources')
      if (r.ok) setSources(await r.json())
    } catch {}
  }

  useEffect(() => { loadSources(); pollStatus(); return () => clearTimeout(pollRef.current) }, [])

  const pollStatus = useCallback(async () => {
    try {
      const [sr, lr] = await Promise.all([
        fetch('/api/pipeline/status'),
        fetch(`/api/pipeline/logs?since=${logIndexRef.current}`),
      ])
      const s = await sr.json()
      const ld = await lr.json()
      setStatus(s)
      if (ld.logs.length) {
        logIndexRef.current = ld.total
        setLogs(prev => [...prev, ...ld.logs])
      }
      if (s.status === 'running' || s.status === 'stopping') {
        pollRef.current = setTimeout(pollStatus, 2000)
      } else {
        onStatsChange()
      }
    } catch { pollRef.current = setTimeout(pollStatus, 3000) }
  }, [onStatsChange])

  useEffect(() => {
    if (logBoxRef.current) {
      const el = logBoxRef.current
      const atBottom = el.scrollHeight - el.scrollTop <= el.clientHeight + 60
      if (atBottom) el.scrollTop = el.scrollHeight
    }
  }, [logs])

  const start = async (runMode = 'all') => {
    const params = new URLSearchParams()
    if (runMode === 'single' && singleSource) {
      params.set('source_id', singleSource)
      params.set('force', 'true')
    }
    const r = await fetch(`/api/pipeline/start?${params}`, { method: 'POST' })
    const d = await r.json()
    if (!r.ok) { alert(d.detail || 'Cannot start.'); return }
    logIndexRef.current = 0; setLogs([])
    pollRef.current = setTimeout(pollStatus, 500)
    setStatus({ status: 'running' })
  }

  const stop = async () => {
    const r = await fetch('/api/pipeline/stop', { method: 'POST' })
    const d = await r.json()
    if (!r.ok) { alert(d.detail || 'Cannot stop.'); return }
    setStatus(s => ({ ...s, status: 'stopping' }))
  }

  const purge = async (st) => {
    if (!confirm(`Permanently delete ALL ${st} articles?`)) return
    const r = await fetch(`/api/articles/purge-discards?status=${st}`, { method: 'POST' })
    const d = await r.json()
    if (!r.ok) { alert(d.detail || 'Purge failed.'); return }
    alert(`Purged ${d.deleted.toLocaleString()} ${st} articles.`)
    onStatsChange()
  }

  const dbInit = async () => {
    const r = await fetch('/api/db/init', { method: 'POST' })
    const d = await r.json()
    alert(r.ok ? 'Database initialized.' : (d.detail || 'Failed.'))
  }

  const running = status.status === 'running' || status.status === 'stopping'

  const visibleLogs = logFilter === 'all' ? logs : logs.filter(e => e.worker === logFilter)

  const timing = (() => {
    if (!status.started_at) return ''
    const start = new Date(status.started_at).toLocaleTimeString('en-GB', { hour12: false })
    if (status.finished_at) {
      const end = new Date(status.finished_at).toLocaleTimeString('en-GB', { hour12: false })
      const secs = Math.round((new Date(status.finished_at) - new Date(status.started_at)) / 1000)
      return `${start} → ${end} (${secs}s)`
    }
    return `Running since ${start}`
  })()

  return (
    <div className="ops-view">
      <div className="ops-header">
        <div>
          <h2 className="intel-title">Pipeline Control</h2>
          <p className="intel-sub">Run ingestion, watch live logs, and manage the corpus.</p>
        </div>
        <span className={`pipeline-badge badge-${status.status}`}>{status.status}</span>
      </div>

      <div className="ops-shell">
      <div className="ops-left">
        <div className="ops-group-label">Run</div>
        {/* Full run card */}
        <div className="ops-card">
          <div className="ops-card-title">Full Run</div>
          <div className="ops-controls">
            <button className="btn btn-start" onClick={() => start('all')} disabled={running}>
              ▶ Start
            </button>
            <button className="btn btn-stop" onClick={stop} disabled={!running || status.status === 'stopping'}>
              ■ Stop
            </button>
            <span className={`pipeline-badge badge-${status.status}`}>{status.status}</span>
          </div>
          {timing && <div className="ops-timing">{timing}</div>}
        </div>

        {/* Single source card */}
        <div className="ops-card">
          <div className="ops-card-title">Single Source</div>
          <select className="ops-source-select" value={singleSource} onChange={e => setSingleSource(e.target.value)}>
            <option value="">— select source —</option>
            {sources.map(s => <option key={s.id} value={s.id}>{s.name || s.domain}</option>)}
          </select>
          <div className="ops-controls">
            <button className="btn btn-start" onClick={() => start('single')} disabled={running || !singleSource}>
              ▶ Start
            </button>
            <button className="btn btn-stop" onClick={stop} disabled={!running || status.status === 'stopping'}>
              ■ Stop
            </button>
          </div>
        </div>

        <div className="ops-group-label">Maintenance</div>
        {/* Maintenance — filtered */}
        <div className="ops-card">
          <div className="ops-card-title">Clear Filtered</div>
          <div className="ops-card-desc">Permanently delete all articles marked as filtered.</div>
          <button className="btn btn-ghost ops-maint-btn ops-maint-btn-filtered" onClick={() => purge('filtered')}>🗑 Delete filtered</button>
        </div>

        {/* Maintenance — error */}
        <div className="ops-card">
          <div className="ops-card-title">Clear Errors</div>
          <div className="ops-card-desc">Permanently delete all articles that failed enrichment.</div>
          <button className="btn btn-ghost ops-maint-btn ops-maint-btn-error" onClick={() => purge('error')}>🗑 Delete errors</button>
        </div>

        {/* Maintenance — outdated */}
        <div className="ops-card">
          <div className="ops-card-title">Clear Outdated</div>
          <div className="ops-card-desc">Permanently delete all articles marked as outdated.</div>
          <button className="btn btn-ghost ops-maint-btn ops-maint-btn-outdated" onClick={() => purge('outdated')}>🗑 Delete outdated</button>
        </div>

        {/* Init DB */}
        <div className="ops-card">
          <div className="ops-card-title">Init DB</div>
          <div className="ops-card-desc">Create or migrate database tables.</div>
          <button className="btn btn-ghost ops-maint-btn ops-maint-btn-initdb" onClick={dbInit}>▶ Init DB</button>
        </div>
      </div>

      {/* Log panel */}
      <div className="ops-right">
        <div className="ops-log-header">
          <span className="ops-log-title">Live Log</span>
          <div className="log-filter-tabs">
            {['all', 'gather', 'enrich', 'categorize', 'system'].map(w => (
              <button key={w} className={`log-tab ${logFilter === w ? 'active' : ''}`} onClick={() => setLogFilter(w)}>{w}</button>
            ))}
          </div>
          <button className="btn btn-ghost" style={{ fontSize: 11 }} onClick={() => setLogs([])}>Clear</button>
        </div>
        <div className="ops-log" ref={logBoxRef}>
          {visibleLogs.length === 0
            ? <div className="log-placeholder">Start the pipeline to see live output.</div>
            : visibleLogs.map((e, i) => {
                const ts = new Date(e.ts).toLocaleTimeString('en-GB', { hour12: false })
                const worker = e.worker || 'system'
                return (
                  <div key={i} className={`log-line log-${e.level?.toLowerCase()} log-worker-${worker}`}>
                    <span className="log-ts">{ts}</span>
                    <span className={`log-worker-tag tag-${worker}`}>{worker}</span>
                    <span className="log-msg">{e.msg}</span>
                  </div>
                )
              })
          }
        </div>
      </div>
      </div>
    </div>
  )
}
