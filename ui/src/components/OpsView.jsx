import { useState, useEffect, useRef } from 'react'
import { useApi, getJson, sendJson } from '../api.js'
import ApiError from './ApiError.jsx'
import './OpsView.css'

const LOG_WORKERS = ['all', 'gather', 'enrich', 'system']

export default function OpsView({ onStatsChange }) {
  const [status, setStatus] = useState({ status: 'idle' })
  const [logs, setLogs] = useState([])
  const [logFilter, setLogFilter] = useState('all')
  const [singleSource, setSingleSource] = useState('')
  const [error, setError] = useState(null)
  // Bumped on every start so the polling loop below restarts.
  const [pollRun, setPollRun] = useState(0)
  const logBoxRef = useRef(null)
  const logIndexRef = useRef(0)

  const sourceList = useApi('/api/sources')
  const sources = sourceList.data ?? []

  // Poll status + new log lines: every 2s while the pipeline runs, once
  // otherwise (and back off to 3s while the API is unreachable).
  useEffect(() => {
    let timer
    let cancelled = false
    const tick = async () => {
      try {
        const [s, ld] = await Promise.all([
          getJson('/api/pipeline/status'),
          getJson(`/api/pipeline/logs?since=${logIndexRef.current}`),
        ])
        if (cancelled) return
        setStatus(s)
        if (ld.logs.length) {
          logIndexRef.current = ld.total
          setLogs(prev => [...prev, ...ld.logs])
        }
        if (s.status === 'running' || s.status === 'stopping') {
          timer = setTimeout(tick, 2000)
        } else {
          onStatsChange()
        }
      } catch {
        if (!cancelled) timer = setTimeout(tick, 3000)
      }
    }
    tick()
    return () => { cancelled = true; clearTimeout(timer) }
  }, [pollRun, onStatsChange])

  useEffect(() => {
    if (logBoxRef.current) {
      const el = logBoxRef.current
      const atBottom = el.scrollHeight - el.scrollTop <= el.clientHeight + 60
      if (atBottom) el.scrollTop = el.scrollHeight
    }
  }, [logs])

  // Run an action; a failure is shown in the banner instead of an alert.
  const act = async (request) => {
    setError(null)
    try {
      return await request()
    } catch (err) {
      setError(err)
      return null
    }
  }

  const start = async (runMode = 'all') => {
    const params = new URLSearchParams()
    if (runMode === 'single' && singleSource) {
      params.set('source_id', singleSource)
      params.set('force', 'true')
    }
    if (!await act(() => sendJson('POST', `/api/pipeline/start?${params}`))) return
    logIndexRef.current = 0; setLogs([])
    setStatus({ status: 'running' })
    setPollRun(n => n + 1)
  }

  const stop = async () => {
    if (!await act(() => sendJson('POST', '/api/pipeline/stop'))) return
    setStatus(s => ({ ...s, status: 'stopping' }))
  }

  const purge = async (st) => {
    if (!confirm(`Permanently delete ALL ${st} articles?`)) return
    const d = await act(() => sendJson('POST', `/api/articles/purge-discards?status=${st}`))
    if (!d) return
    alert(`Purged ${d.deleted.toLocaleString()} ${st} articles.`)
    onStatsChange()
  }

  const dbInit = async () => {
    if (await act(() => sendJson('POST', '/api/db/init'))) alert('Database initialized.')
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

      <ApiError error={error || sourceList.error} onRetry={error ? undefined : sourceList.reload} />
      {status.status === 'error' && status.error && (
        <ApiError error={new Error(`Pipeline stopped with an error: ${status.error}`)} />
      )}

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
            {LOG_WORKERS.map(w => (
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
