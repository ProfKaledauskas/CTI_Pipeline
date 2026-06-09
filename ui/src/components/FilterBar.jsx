import './FilterBar.css'

const STATUS_OPTS = [
  { value: '', label: 'All statuses' },
  { value: 'enriched',   label: 'Enriched' },
  { value: 'discovered', label: 'Discovered' },
  { value: 'error',      label: 'Error' },
  { value: 'filtered',   label: 'Filtered' },
  { value: 'outdated',   label: 'Outdated' },
]

export default function FilterBar({ filters, setFilters, taxonomy }) {
  const set = (key, val) => setFilters(f => ({ ...f, [key]: val }))
  const hasActive = Object.values(filters).some(Boolean)

  return (
    <div className="filterbar">
      <Select label="Status" value={filters.status} onChange={v => set('status', v)}>
        {STATUS_OPTS.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
      </Select>

      <div className="filter-date-group">
        <input
          className="filter-date"
          type="date"
          value={filters.dateFrom}
          onChange={e => set('dateFrom', e.target.value)}
          title="From date"
        />
        <span className="filter-sep">–</span>
        <input
          className="filter-date"
          type="date"
          value={filters.dateTo}
          onChange={e => set('dateTo', e.target.value)}
          title="To date"
        />
      </div>

      <div className="filter-divider" />

      <Select label="Country" value={filters.country} onChange={v => set('country', v)}>
        <option value="">All countries</option>
        {taxonomy.countries.map(c => <option key={c} value={c}>{c}</option>)}
      </Select>

      <Select label="Sector" value={filters.sector} onChange={v => set('sector', v)}>
        <option value="">All sectors</option>
        {taxonomy.sectors.map(s => <option key={s} value={s}>{s}</option>)}
      </Select>

      <Select label="Group" value={filters.group} onChange={v => set('group', v)}>
        <option value="">All groups</option>
        {taxonomy.groups.map(g => <option key={g} value={g}>{g}</option>)}
      </Select>

      {hasActive && (
        <button
          className="btn btn-ghost filter-clear"
          onClick={() => setFilters({ status: '', source: '', dateFrom: '', dateTo: '', country: '', sector: '', group: '' })}
        >
          ✕ Clear
        </button>
      )}
    </div>
  )
}

function Select({ label, value, onChange, children }) {
  return (
    <label className="filter-select-wrap">
      <span className="filter-label">{label}</span>
      <select className="filter-select" value={value} onChange={e => onChange(e.target.value)}>
        {children}
      </select>
    </label>
  )
}
