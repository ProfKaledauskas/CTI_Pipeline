import { Tag } from './Tags.jsx'
import { topicLabel } from './topics.js'
import './ArticleCard.css'

function highlight(text, query) {
  if (!query || !text) return text
  const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const parts = text.split(new RegExp(`(${escaped})`, 'gi'))
  return parts.map((p, i) =>
    new RegExp(`^${escaped}$`, 'i').test(p)
      ? <mark key={i} className="hl">{p}</mark>
      : p
  )
}

export default function ArticleCard({ article: a, selected, onSelect, onDelete, query }) {
  const cat = a.categories || {}
  const ind = a.indicators || {}

  const dateStr = a.published_at
    ? new Date(a.published_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
    : '—'

  const chips = [
    ...(a.topics || []).map(v => ({ type: v, v: topicLabel(v) })),
    ...(cat.countries || []).slice(0, 2).map(v => ({ type: 'country', v })),
    ...(cat.sectors   || []).slice(0, 1).map(v => ({ type: 'sector',  v })),
    ...(cat.groups    || []).slice(0, 2).map(v => ({ type: 'group',   v })),
    ...(ind.cves      || []).slice(0, 3).map(v => ({ type: 'cve',     v })),
    ...(ind.ips       || []).slice(0, 1).map(v => ({ type: 'ip',      v })),
    ...(ind.hashes    || []).slice(0, 1).map(v => ({ type: 'hash',    v: v.slice(0, 10) + '…' })),
  ]

  const source = a.source_name || a.source_domain || 'Unknown'
  const iocCount =
    (ind.cves?.length || 0) + (ind.ips?.length || 0) +
    (ind.hashes?.length || 0) + (ind.domains?.length || 0) +
    (ind.urls?.length || 0)

  return (
    <div className={`article-card ${selected ? 'selected' : ''}`} onClick={onSelect}>
      <div className="card-top">
        <span className={`dot dot-${a.status}`} />
        <span className="card-source">{source}</span>
        <span className="card-date">{dateStr}</span>
        {ind.cves?.length > 0 && (
          <span className="card-flag card-flag-cve" title={`${ind.cves.length} CVE(s)`}>🛡 {ind.cves.length}</span>
        )}
        {iocCount > 0 && (
          <span className="card-flag" title={`${iocCount} indicators`}>{iocCount} IOC</span>
        )}
        <button
          className="card-delete"
          title="Delete"
          onClick={e => { e.stopPropagation(); onDelete() }}
        >✕</button>
      </div>

      <h3 className="card-title">{highlight(a.title || '(no title)', query)}</h3>

      {(() => {
        const desc = (a.ai_summary || a.summary || '').replace(/<[^>]+>/g, '')
        if (!desc) return null
        return (
          <p className="card-summary">
            {highlight(desc.slice(0, 180), query)}
            {desc.length > 180 ? '…' : ''}
          </p>
        )
      })()}

      {chips.length > 0 && (
        <div className="card-chips">
          {chips.map((c, i) => <Tag key={i} type={c.type}>{c.v}</Tag>)}
        </div>
      )}
    </div>
  )
}
