import { useState, useEffect, useRef, useCallback } from 'react'
import { Chart, registerables } from 'chart.js'
import './DashboardView.css'

Chart.register(...registerables)

function destroyChart(ref) {
  if (ref.current) {
    ref.current.destroy()
    ref.current = null
  }
}

export default function DashboardView() {
  const [data, setData] = useState(null)
  const [stats, setStats] = useState(null)
  const [initialLoad, setInitialLoad] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const countryCanvasRef = useRef(null)
  const sectorCanvasRef  = useRef(null)
  const countryChart = useRef(null)
  const sectorChart  = useRef(null)

  const load = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true)
    try {
      const [dr, sr] = await Promise.all([fetch('/api/dashboard'), fetch('/api/stats')])
      if (dr.ok) setData(await dr.json())
      if (sr.ok) setStats(await sr.json())
    } catch {}
    setInitialLoad(false)
    setRefreshing(false)
  }, [])

  useEffect(() => { load(false) }, [load])

  useEffect(() => {
    if (!data) return

    destroyChart(countryChart)
    destroyChart(sectorChart)

    const opts = {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: '#6b7a96', font: { size: 11 } }, grid: { color: '#252d3d' } },
        y: { ticks: { color: '#cdd5e0', font: { size: 11 } }, grid: { display: false } },
      },
    }

    if (countryCanvasRef.current && data.top_countries?.length) {
      countryChart.current = new Chart(countryCanvasRef.current, {
        type: 'bar',
        data: {
          labels: data.top_countries.map(d => d.name),
          datasets: [{ label: 'Articles', data: data.top_countries.map(d => d.count),
            backgroundColor: '#2563eb66', borderColor: '#3b82f6', borderWidth: 1, borderRadius: 3 }],
        },
        options: { indexAxis: 'y', ...opts },
      })
    }

    if (sectorCanvasRef.current && data.top_sectors?.length) {
      sectorChart.current = new Chart(sectorCanvasRef.current, {
        type: 'bar',
        data: {
          labels: data.top_sectors.map(d => d.name),
          datasets: [{ label: 'Articles', data: data.top_sectors.map(d => d.count),
            backgroundColor: '#7e22ce66', borderColor: '#a855f7', borderWidth: 1, borderRadius: 3 }],
        },
        options: { indexAxis: 'y', ...opts },
      })
    }
  }, [data])

  useEffect(() => {
    return () => {
      destroyChart(countryChart)
      destroyChart(sectorChart)
    }
  }, [])

  if (initialLoad) return <div className="dash-loading"><span className="spinner" /></div>
  if (!data)       return <div className="dash-loading">Failed to load dashboard.</div>

  const topGroup = data.top_groups?.[0]?.count || 1

  return (
    <div className="dash-shell">
      <div className="dash-toolbar">
        <span className="dash-title">Intelligence Dashboard</span>
        <button className="btn btn-ghost" onClick={() => load(true)} disabled={refreshing}>
          {refreshing ? <span className="spinner" style={{ width: 12, height: 12 }} /> : '↻'} Refresh
        </button>
      </div>

      {stats && (
        <div className="dash-stats">
          {[
            { label: 'Total Articles', val: stats.total      ?? 0, color: 'var(--text)' },
            { label: 'Enriched',       val: stats.enriched   ?? 0, color: 'var(--green)' },
            { label: 'Discovered',     val: stats.discovered ?? 0, color: 'var(--yellow)' },
            { label: 'Labeled',        val: stats.labeled    ?? 0, color: 'var(--purple)' },
            { label: 'Errors',         val: stats.error      ?? 0, color: 'var(--red)' },
          ].map(s => (
            <div key={s.label} className="stat-card">
              <div className="stat-val" style={{ color: s.color }}>{s.val.toLocaleString()}</div>
              <div className="stat-label">{s.label}</div>
            </div>
          ))}
        </div>
      )}

      <div className="dash-charts">
        {data.top_countries?.length > 0 && (
          <div className="dash-chart-card">
            <div className="chart-title">Top Countries</div>
            <canvas ref={countryCanvasRef} />
          </div>
        )}
        {data.top_sectors?.length > 0 && (
          <div className="dash-chart-card">
            <div className="chart-title">Top Sectors</div>
            <canvas ref={sectorCanvasRef} />
          </div>
        )}
      </div>

      {data.top_groups?.length > 0 && (
        <div className="dash-groups">
          <div className="chart-title">Top Threat Groups</div>
          <div className="groups-list">
            {data.top_groups.map(g => (
              <div key={g.name} className="group-row">
                <span className="group-name">{g.name}</span>
                <div className="group-bar-wrap">
                  <div className="group-bar" style={{ width: `${Math.round(g.count / topGroup * 100)}%` }} />
                </div>
                <span className="group-count">{g.count}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
