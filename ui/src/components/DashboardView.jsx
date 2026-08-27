import { useState, useEffect, useCallback } from 'react'
import {
  AreaChart, Area,
  BarChart, Bar,
  RadarChart, Radar, PolarGrid, PolarAngleAxis,
  Treemap,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer, Cell,
} from 'recharts'
import './DashboardView.css'

const C = {
  blue:   '#3b82f6',
  purple: '#a855f7',
  green:  '#22c55e',
  orange: '#f97316',
  teal:   '#14b8a6',
  red:    '#ef4444',
  yellow: '#eab308',
  pink:   '#ec4899',
  indigo: '#6366f1',
  cyan:   '#06b6d4',
}
const PALETTE = Object.values(C)

const TT_STYLE = {
  backgroundColor: '#181d28',
  border: '1px solid #2e3a50',
  borderRadius: 6,
  fontSize: 11,
  color: '#cdd5e0',
}

// Shared custom tooltip — works for any single-value bar/area
function SimpleTip({ active, payload, label, unit = 'articles', color }) {
  if (!active || !payload?.length) return null
  const clr = color || payload[0]?.color || '#3b82f6'
  return (
    <div className="dash-tooltip">
      <div className="dash-tt-label">{label ?? payload[0]?.payload?.name}</div>
      <div className="dash-tt-row">
        <span style={{ color: clr }}>●</span>
        {payload[0].value.toLocaleString()} {unit}
      </div>
    </div>
  )
}

function TreemapTip({ active, payload }) {
  if (!active || !payload?.length) return null
  const d = payload[0]?.payload
  if (!d) return null
  return (
    <div className="dash-tooltip">
      <div className="dash-tt-label">{d.name}</div>
      <div className="dash-tt-row">
        <span style={{ color: '#a855f7' }}>●</span>
        {(d.value ?? d.size ?? 0).toLocaleString()} articles
      </div>
    </div>
  )
}

function SourceTip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return (
    <div className="dash-tooltip">
      <div className="dash-tt-label">{label}</div>
      {payload.map(p => (
        <div key={p.dataKey} className="dash-tt-row">
          <span style={{ color: p.fill }}>●</span>
          {p.name}: {p.value.toLocaleString()}
        </div>
      ))}
    </div>
  )
}

function CardTitle({ children }) {
  return <div className="chart-title">{children}</div>
}

function Card({ children, className = '' }) {
  return <div className={`dash-chart-card ${className}`}>{children}</div>
}

// Custom tooltip for volume area chart
function VolumeTip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return (
    <div style={TT_STYLE} className="dash-tooltip">
      <div className="dash-tt-label">{label}</div>
      <div className="dash-tt-row"><span style={{ color: C.blue }}>●</span> {payload[0].value} articles</div>
    </div>
  )
}

// Treemap content renderer
function TreemapContent({ x, y, width, height, name, value, depth, index }) {
  if (width < 30 || height < 20) return null
  return (
    <g>
      <rect x={x} y={y} width={width} height={height}
        fill={PALETTE[index % PALETTE.length]}
        fillOpacity={0.25}
        stroke={PALETTE[index % PALETTE.length]}
        strokeWidth={1}
        rx={3}
      />
      {width > 60 && height > 28 && (
        <text x={x + width / 2} y={y + height / 2} textAnchor="middle"
          dominantBaseline="central" fill="#cdd5e0" fontSize={11} fontWeight={600}>
          {name}
        </text>
      )}
      {width > 60 && height > 44 && (
        <text x={x + width / 2} y={y + height / 2 + 14} textAnchor="middle"
          dominantBaseline="central" fill="#8b95a8" fontSize={10}>
          {value}
        </text>
      )}
    </g>
  )
}

export default function DashboardView() {
  const [data, setData]       = useState(null)
  const [stats, setStats]     = useState(null)
  const [initialLoad, setInitialLoad] = useState(true)
  const [refreshing, setRefreshing]   = useState(false)
  const [activeGroup, setActiveGroup] = useState(null)

  const load = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true)
    try {
      const [dr, sr] = await Promise.all([fetch('/api/dashboard'), fetch('/api/stats')])
      if (dr.ok) {
        const d = await dr.json()
        setData(d)
        if (d.apt_timeline?.length) setActiveGroup(d.apt_timeline[0].group)
      }
      if (sr.ok) setStats(await sr.json())
    } catch {}
    setInitialLoad(false)
    setRefreshing(false)
  }, [])

  useEffect(() => { load(false) }, [load])

  if (initialLoad) return <div className="dash-loading"><span className="spinner" /></div>
  if (!data)       return <div className="dash-loading">Failed to load dashboard.</div>

  // --- Volume chart data ---
  const volumeData = (data.volume || []).map(d => ({
    day: d.day.slice(5),  // MM-DD
    cnt: d.cnt,
  }))

  // --- Radar data: top 8 sectors ---
  const radarData = (data.top_sectors || []).slice(0, 8).map(s => ({
    sector: s.name.length > 18 ? s.name.slice(0, 16) + '…' : s.name,
    value: s.count,
  }))

  // --- APT timeline for selected group ---
  const aptEntry = data.apt_timeline?.find(e => e.group === activeGroup)
  const aptData = aptEntry
    ? Object.entries(aptEntry.days)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([day, cnt]) => ({ day: day.slice(5), cnt }))
    : []

  // --- Source stacked bar ---
  const sourceData = (data.sources || []).slice(0, 10).map(s => ({
    name: s.label.length > 20 ? s.label.slice(0, 18) + '…' : s.label,
    enriched:   s.enriched   || 0,
    discovered: s.discovered || 0,
    error:      s.error      || 0,
  }))

  // --- Treemap sectors ---
  const treemapData = (data.top_sectors || []).map((s, i) => ({
    name: s.name,
    size: s.count,
  }))

  return (
    <div className="dash-shell">
      <div className="dash-toolbar">
        <span className="dash-title">Intelligence Dashboard</span>
        <button className="btn btn-ghost" onClick={() => load(true)} disabled={refreshing}>
          {refreshing ? <span className="spinner" style={{ width: 12, height: 12 }} /> : '↻'} Refresh
        </button>
      </div>

      {/* Pipeline status stats — the platform's live totals, up top. */}
      {stats && (
        <div className="dash-stats">
          {[
            { label: 'Total',      val: stats.total      ?? 0, color: C.blue },
            { label: 'Enriched',   val: stats.enriched   ?? 0, color: C.green },
            { label: 'Discovered', val: stats.discovered ?? 0, color: C.yellow },
            { label: 'Labeled',    val: stats.labeled    ?? 0, color: C.purple },
            { label: 'Errors',     val: stats.error      ?? 0, color: C.red },
          ].map(s => (
            <div key={s.label} className="stat-card">
              <div className="stat-val" style={{ color: s.color }}>{s.val.toLocaleString()}</div>
              <div className="stat-label">{s.label}</div>
            </div>
          ))}
        </div>
      )}

      <div className="dash-body">

        {/* Row 1: Volume area + Sector radar */}
        <div className="dash-row">
          {volumeData.length > 0 && (
            <Card className="dash-card-wide">
              <CardTitle>Article Volume — Last 90 Days</CardTitle>
              <ResponsiveContainer width="100%" height={200}>
                <AreaChart data={volumeData} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="volGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%"  stopColor={C.blue} stopOpacity={0.3} />
                      <stop offset="95%" stopColor={C.blue} stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#252d3d" />
                  <XAxis dataKey="day" tick={{ fill: '#5a6478', fontSize: 10 }} interval={13} />
                  <YAxis tick={{ fill: '#5a6478', fontSize: 10 }} />
                  <Tooltip content={<VolumeTip />} />
                  <Area type="monotone" dataKey="cnt" stroke={C.blue} strokeWidth={2}
                    fill="url(#volGrad)" dot={false} activeDot={{ r: 4, fill: C.blue }} />
                </AreaChart>
              </ResponsiveContainer>
            </Card>
          )}

          {radarData.length > 2 && (
            <Card>
              <CardTitle>Sector Distribution</CardTitle>
              <ResponsiveContainer width="100%" height={200}>
                <RadarChart data={radarData} margin={{ top: 0, right: 20, left: 20, bottom: 0 }}>
                  <PolarGrid stroke="#252d3d" />
                  <PolarAngleAxis dataKey="sector" tick={{ fill: '#8b95a8', fontSize: 9 }} />
                  <Radar dataKey="value" stroke={C.purple} fill={C.purple} fillOpacity={0.25}
                    dot={{ fill: C.purple, r: 2 }} />
                  <Tooltip contentStyle={TT_STYLE} />
                </RadarChart>
              </ResponsiveContainer>
            </Card>
          )}
        </div>

        {/* Row 2: Country bar + Sector treemap */}
        <div className="dash-row">
          {data.top_countries?.length > 0 && (
            <Card>
              <CardTitle>Top Countries</CardTitle>
              <ResponsiveContainer width="100%" height={220}>
                <BarChart
                  data={(data.top_countries || []).slice(0, 12)}
                  layout="vertical"
                  margin={{ top: 0, right: 16, left: 4, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#252d3d" horizontal={false} />
                  <XAxis type="number" tick={{ fill: '#5a6478', fontSize: 10 }} />
                  <YAxis type="category" dataKey="name" width={90}
                    tick={{ fill: '#8b95a8', fontSize: 11 }} />
                  <Tooltip content={<SimpleTip color={C.blue} />} cursor={{ fill: '#252d3d' }} />
                  <Bar dataKey="count" radius={[0, 3, 3, 0]}>
                    {(data.top_countries || []).slice(0, 12).map((_, i) => (
                      <Cell key={i} fill={C.blue} fillOpacity={1 - i * 0.05} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </Card>
          )}

          {treemapData.length > 0 && (
            <Card>
              <CardTitle>Sectors — Treemap</CardTitle>
              <ResponsiveContainer width="100%" height={220}>
                <Treemap
                  data={treemapData}
                  dataKey="size"
                  aspectRatio={4 / 3}
                  content={<TreemapContent />}
                >
                  <Tooltip content={<TreemapTip />} />
                </Treemap>
              </ResponsiveContainer>
            </Card>
          )}
        </div>

        {/* Row 3: APT group timeline */}
        {data.apt_timeline?.length > 0 && (
          <Card className="dash-card-full">
            <div className="dash-apt-header">
              <CardTitle>APT Activity Timeline</CardTitle>
              <div className="dash-apt-tabs">
                {data.apt_timeline.map(e => (
                  <button
                    key={e.group}
                    className={`dash-apt-tab ${activeGroup === e.group ? 'active' : ''}`}
                    onClick={() => setActiveGroup(e.group)}
                  >
                    {e.group}
                  </button>
                ))}
              </div>
            </div>
            <ResponsiveContainer width="100%" height={160}>
              <AreaChart data={aptData} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="aptGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor={C.orange} stopOpacity={0.35} />
                    <stop offset="95%" stopColor={C.orange} stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#252d3d" />
                <XAxis dataKey="day" tick={{ fill: '#5a6478', fontSize: 10 }} interval={6} />
                <YAxis tick={{ fill: '#5a6478', fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TT_STYLE} />
                <Area type="monotone" dataKey="cnt" name="Articles" stroke={C.orange}
                  strokeWidth={2} fill="url(#aptGrad)" dot={false}
                  activeDot={{ r: 4, fill: C.orange }} />
              </AreaChart>
            </ResponsiveContainer>
          </Card>
        )}

        {/* Row 4: Source breakdown — horizontal scrollable bars */}
        {sourceData.length > 0 && (
          <Card className="dash-card-full">
            <CardTitle>Source Breakdown</CardTitle>
            <div className="source-table">
              <div className="source-table-head">
                <span className="source-col-name">Source</span>
                <span className="source-col-bar" />
                <span className="source-col-num" style={{ color: C.green }}>Enriched</span>
                <span className="source-col-num" style={{ color: C.yellow }}>Discovered</span>
                <span className="source-col-num" style={{ color: C.red }}>Error</span>
              </div>
              {sourceData.map(s => {
                const total = s.enriched + s.discovered + s.error || 1
                return (
                  <div key={s.name} className="source-table-row">
                    <span className="source-col-name">{s.name}</span>
                    <span className="source-col-bar">
                      <span className="source-bar-track">
                        <span className="source-bar-seg" style={{ width: `${s.enriched / total * 100}%`, background: C.green }} />
                        <span className="source-bar-seg" style={{ width: `${s.discovered / total * 100}%`, background: C.yellow }} />
                        <span className="source-bar-seg" style={{ width: `${s.error / total * 100}%`, background: C.red }} />
                      </span>
                    </span>
                    <span className="source-col-num">{s.enriched.toLocaleString()}</span>
                    <span className="source-col-num">{s.discovered.toLocaleString()}</span>
                    <span className="source-col-num">{s.error.toLocaleString()}</span>
                  </div>
                )
              })}
            </div>
          </Card>
        )}

      </div>
    </div>
  )
}
