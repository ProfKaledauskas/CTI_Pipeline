import { useState } from 'react'
import './CategoryEditor.css'

export default function CategoryEditor({ article, taxonomy, onSaved, onCancel }) {
  const cat = article.categories || {}
  const [countries, setCountries] = useState(new Set(cat.countries || []))
  const [sectors,   setSectors]   = useState(new Set(cat.sectors   || []))
  const [groups,    setGroups]    = useState(new Set(cat.groups    || []))
  const [saving, setSaving] = useState(false)

  const toggle = (set, setter, val) => {
    setter(prev => {
      const next = new Set(prev)
      next.has(val) ? next.delete(val) : next.add(val)
      return next
    })
  }

  const save = async () => {
    setSaving(true)
    try {
      const r = await fetch(`/api/articles/${article.id}/categories`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          countries: [...countries].sort(),
          sectors:   [...sectors].sort(),
          groups:    [...groups].sort(),
        }),
      })
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      onSaved()
    } catch (err) {
      alert('Failed to save: ' + err.message)
    }
    setSaving(false)
  }

  return (
    <div className="cat-editor">
      <ChipGroup label="Countries" items={taxonomy.countries} selected={countries} onToggle={v => toggle(countries, setCountries, v)} cls="country" />
      <ChipGroup label="Sectors"   items={taxonomy.sectors}   selected={sectors}   onToggle={v => toggle(sectors,   setSectors,   v)} cls="sector"  />
      <ChipGroup label="Groups"    items={taxonomy.groups}    selected={groups}    onToggle={v => toggle(groups,    setGroups,    v)} cls="group"   />

      <div className="cat-editor-actions">
        <button className="btn btn-ghost btn-xs" onClick={onCancel}>Cancel</button>
        <button className="btn btn-ghost btn-xs" style={{ color: 'var(--red)' }}
          onClick={() => { setCountries(new Set()); setSectors(new Set()); setGroups(new Set()) }}>
          Clear all
        </button>
        <button className="btn btn-primary btn-xs" onClick={save} disabled={saving}>
          {saving ? 'Saving…' : 'Save & mark reviewed'}
        </button>
      </div>
    </div>
  )
}

function ChipGroup({ label, items, selected, onToggle, cls }) {
  return (
    <div className="cat-section">
      <div className="cat-section-label">{label}</div>
      <div className="cat-chips">
        {items.map(v => (
          <button
            key={v}
            className={`cat-chip cat-chip-${cls} ${selected.has(v) ? 'selected' : ''}`}
            onClick={() => onToggle(v)}
          >
            {v}
          </button>
        ))}
      </div>
    </div>
  )
}
