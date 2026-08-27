import { useState, useEffect } from 'react'
import { topicLabel } from './topics.js'
import './FilterBar.css'

const STATUS_OPTS = [
  { value: '',           label: 'All statuses' },
  { value: 'enriched',   label: 'Enriched' },
  { value: 'discovered', label: 'Discovered' },
  { value: 'error',      label: 'Error' },
  { value: 'filtered',   label: 'Filtered' },
  { value: 'outdated',   label: 'Outdated' },
]

const SORT_OPTS = [
  { value: '',        label: 'Most relevant' },
  { value: 'recent',  label: 'Recently added' },
  { value: 'pubdate', label: 'Publish date' },
]

const EMPTY = { status: '', source: '', sort: '', dateFrom: '', dateTo: '', topic: '', country: '', sector: '', group: '' }

export default function FilterBar({ filters, setFilters, taxonomy, variant }) {
  const rail = variant === 'rail'
  const [sources, setSources] = useState([])
  // In the rail the fields are always shown; the top-bar variant toggles.
  const [open, setOpen] = useState(rail)

  useEffect(() => {
    fetch('/api/sources')
      .then(r => r.ok ? r.json() : [])
      .then(d => setSources(d))
      .catch(() => {})
  }, [])

  const set = (key, val) => setFilters(f => ({ ...f, [key]: val }))
  const activeCount = Object.values(filters).filter(Boolean).length
  const showFields = rail || open

  return (
    <div className={`filterbar ${rail ? 'filterbar-rail' : ''} ${open ? 'filterbar-open' : ''}`}>
      <div className="filterbar-toggle-row">
        {rail ? (
          <span className="filterbar-rail-title">
            Filters
            {activeCount > 0 && <span className="filterbar-badge">{activeCount}</span>}
          </span>
        ) : (
          <button className="filterbar-toggle-btn" onClick={() => setOpen(o => !o)}>
            <span className="filterbar-toggle-icon">{open ? '▾' : '▸'}</span>
            Filters
            {activeCount > 0 && <span className="filterbar-badge">{activeCount}</span>}
          </button>
        )}

        {activeCount > 0 && (
          <button className="btn btn-ghost filter-clear" onClick={() => setFilters(EMPTY)}>
            ✕ Clear
          </button>
        )}
      </div>

      {showFields && (
        <div className="filterbar-grid">
          <Field label="Status">
            <select className="filter-select" value={filters.status} onChange={e => set('status', e.target.value)}>
              {STATUS_OPTS.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </Field>

          <Field label="Source">
            <select className="filter-select" value={filters.source} onChange={e => set('source', e.target.value)}>
              <option value="">All sources</option>
              {sources.map(s => <option key={s.id} value={s.id}>{s.name || s.domain}</option>)}
            </select>
          </Field>

          <Field label="Sort">
            <select className="filter-select" value={filters.sort} onChange={e => set('sort', e.target.value)}>
              {SORT_OPTS.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </Field>

          <Field label="Date range">
            <div className="filter-date-group">
              <input
                className="filter-date"
                type="date"
                value={filters.dateFrom}
                onChange={e => set('dateFrom', e.target.value)}
                title="From"
              />
              <span className="filter-sep">–</span>
              <input
                className="filter-date"
                type="date"
                value={filters.dateTo}
                onChange={e => set('dateTo', e.target.value)}
                title="To"
              />
            </div>
          </Field>

          <Field label="Topic">
            <select className="filter-select" value={filters.topic} onChange={e => set('topic', e.target.value)}>
              <option value="">All topics</option>
              {(taxonomy.topics || []).map(t => <option key={t} value={t}>{topicLabel(t)}</option>)}
            </select>
          </Field>

          <Field label="Country">
            <select className="filter-select" value={filters.country} onChange={e => set('country', e.target.value)}>
              <option value="">All countries</option>
              {taxonomy.countries.map(c => <option key={c} value={c}>{c}</option>)}
            </select>
          </Field>

          <Field label="Sector">
            <select className="filter-select" value={filters.sector} onChange={e => set('sector', e.target.value)}>
              <option value="">All sectors</option>
              {taxonomy.sectors.map(s => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>

          <Field label="Group">
            <select className="filter-select" value={filters.group} onChange={e => set('group', e.target.value)}>
              <option value="">All groups</option>
              {taxonomy.groups.map(g => <option key={g} value={g}>{g}</option>)}
            </select>
          </Field>
        </div>
      )}
    </div>
  )
}

function Field({ label, children }) {
  return (
    <label className="filter-field">
      <span className="filter-label">{label}</span>
      {children}
    </label>
  )
}
