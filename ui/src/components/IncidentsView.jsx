import { useState, useEffect, useCallback } from 'react'
import { Tag } from './Tags.jsx'
import { iocTagType } from './iocFormat.js'
import './IntelViews.css'

const PAGE_SIZE = 50

const fmt = s => s ? new Date(s).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '—'

// Incidents: clusters of articles about the same event/campaign, formed by
// shared IOCs + actor/CVE overlap in a time window. Same interaction as the
// Feed — a grid of boxes; click one to open it full-page.
export default function IncidentsView({ onOpenArticle, openIncidentId }) {
  const [rows, setRows] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState(null)

  // Arriving from an article's "Appears in Incidents" — open that incident
  // straight to its detail. Fetched by id since it may not be on page 1.
  useEffect(() => {
    if (openIncidentId == null) return
    let alive = true
    fetch(`/api/incidents/${openIncidentId}`)
      .then(r => r.ok ? r.json() : null)
      .then(d => { if (alive && d) setSelected(d) })
      .catch(() => {})
    return () => { alive = false }
  }, [openIncidentId])

  const load = useCallback(async (pg = 1) => {
    setLoading(true)
    const p = new URLSearchParams({ page: pg, page_size: PAGE_SIZE })
    try {
      const r = await fetch(`/api/incidents?${p}`)
      if (r.ok) {
        const d = await r.json()
        setRows(d.incidents)
        setTotal(d.total)
        setPage(pg)
      }
    } catch {}
    setLoading(false)
  }, [])

  useEffect(() => { load(1) }, [load])

  const totalPages = Math.ceil(total / PAGE_SIZE)

  // ── Detail mode: full-page incident with a back arrow (mirrors the Feed). ──
  if (selected) {
    return (
      <div className="feed-detail-page">
        <div className="feed-detail-bar">
          <button className="feed-back-btn" onClick={() => setSelected(null)}>
            <span className="feed-back-arrow">←</span> Back to incidents
          </button>
        </div>
        <div className="feed-detail-scroll">
          <div className="incident-page">
            <h2 className="incident-page-title">{selected.title || `Incident #${selected.id}`}</h2>
            <div className="incident-page-meta">
              <span><strong>{selected.article_count}</strong> articles</span>
              <span><strong>{selected.source_count}</strong> sources</span>
              <span>{fmt(selected.first_seen_at)} – {fmt(selected.last_seen_at)}</span>
            </div>
            {selected.description && (
              <p className="incident-page-desc">
                <span className="ai-badge">AI</span>
                {selected.description}
              </p>
            )}
            <IncidentDetail
              id={selected.id}
              keyIocs={selected.key_iocs}
              actors={selected.top_actors}
              cves={selected.top_cves}
              onOpenArticle={onOpenArticle}
            />
          </div>
        </div>
      </div>
    )
  }

  // ── Grid mode ──
  return (
    <div className="intel-view intel-view-incidents">
      <div className="intel-header">
        <div>
          <h2 className="intel-title">Incidents</h2>
          <p className="intel-sub">Article clusters — the same event or campaign seen across sources.</p>
        </div>
        <span className="intel-count">{loading ? <span className="spinner" /> : `${total.toLocaleString()} incidents`}</span>
      </div>

      <div className="incidents-grid-body">
        {loading && rows.length === 0 ? (
          <div className="intel-empty" style={{ padding: 40 }}><span className="spinner" /></div>
        ) : rows.length === 0 ? (
          <div className="intel-empty">No incidents yet. Clustering runs on the pipeline's IOC-feed cadence.</div>
        ) : (
          <div className="incidents-grid">
            {rows.map(inc => {
              const actors = inc.top_actors || []
              const cves = inc.top_cves || []
              return (
                <button key={inc.id} className="incident-card" onClick={() => setSelected(inc)}>
                  <div className="incident-card-top">
                    <span className="badge badge-corr">{inc.article_count} art</span>
                    <span className="incident-card-src">{inc.source_count} src</span>
                    <span className="incident-card-span">{fmt(inc.first_seen_at)} – {fmt(inc.last_seen_at)}</span>
                  </div>
                  <div className="incident-card-title">{inc.title || `Incident #${inc.id}`}</div>
                  {inc.description && (
                    <p className="incident-card-desc">{inc.description}</p>
                  )}
                  {(actors.length > 0 || cves.length > 0) && (
                    <div className="incident-card-chips">
                      {actors.slice(0, 3).map(a => <Tag key={a} type="group">{a}</Tag>)}
                      {cves.slice(0, 3).map(c => <Tag key={c} type="cve">{c}</Tag>)}
                    </div>
                  )}
                </button>
              )
            })}
          </div>
        )}
      </div>

      {totalPages > 1 && (
        <div className="intel-pagination">
          <button className="btn btn-ghost" disabled={page <= 1} onClick={() => load(page - 1)}>← Prev</button>
          <span className="page-info">Page {page} of {totalPages}</span>
          <button className="btn btn-ghost" disabled={page >= totalPages} onClick={() => load(page + 1)}>Next →</button>
        </div>
      )}
    </div>
  )
}

// key_iocs arrive as "type:value" strings — group them by type so domains,
// IPv4s, hashes etc. are visually separated and readable.
function groupIocs(keyIocs) {
  const g = {}
  ;(keyIocs || []).forEach(k => {
    const idx = k.indexOf(':')
    const type = idx === -1 ? 'ioc' : k.slice(0, idx)
    const val  = idx === -1 ? k : k.slice(idx + 1)
    ;(g[type] ||= []).push(val)
  })
  return g
}

function IncidentDetail({ id, keyIocs, actors, cves, onOpenArticle }) {
  const [articles, setArticles] = useState(null)

  useEffect(() => {
    let alive = true
    fetch(`/api/incidents/${id}`)
      .then(r => r.ok ? r.json() : null)
      .then(d => { if (alive) setArticles(d ? d.articles : []) })
      .catch(() => { if (alive) setArticles([]) })
    return () => { alive = false }
  }, [id])

  const grouped = groupIocs(keyIocs)
  const hasAttrib = (actors && actors.length) || (cves && cves.length)

  return (
    <div className="incident-detail">
      {/* Attribution — the actors and CVEs the cluster links together */}
      {hasAttrib && (
        <div className="incident-attrib">
          {actors && actors.length > 0 && (
            <div className="incident-attrib-row">
              <span className="incident-attrib-label">Actors</span>
              <div className="cell-chips">{actors.map(a => <Tag key={a} type="group">{a}</Tag>)}</div>
            </div>
          )}
          {cves && cves.length > 0 && (
            <div className="incident-attrib-row">
              <span className="incident-attrib-label">CVEs</span>
              <div className="cell-chips">{cves.map(c => <Tag key={c} type="cve">{c}</Tag>)}</div>
            </div>
          )}
        </div>
      )}

      {/* Linking IOCs, grouped by type */}
      {Object.keys(grouped).length > 0 && (
        <div className="incident-ioc-groups">
          <span className="incident-attrib-label">Linked by</span>
          {Object.entries(grouped).map(([type, vals]) => (
            <div key={type} className="incident-ioc-group">
              <Tag type={iocTagType(type)}>{type}</Tag>
              <div className="incident-ioc-vals">
                {vals.map((v, i) => <span key={i} className="mono incident-ioc">{v}</span>)}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Member articles — same boxed, clickable rows as "Articles Sharing
          IOCs"; clicking opens that article's detail. */}
      <div className="incident-articles">
        <span className="incident-attrib-label">Articles</span>
        {articles === null ? (
          <div className="drill-loading"><span className="spinner" /></div>
        ) : (
          <div className="conn-list">
            {articles.map(a => (
              <button
                key={a.id}
                className="conn-item"
                onClick={() => onOpenArticle && onOpenArticle(a.id)}
                title="Open this article"
              >
                <span className={`dot dot-${a.status}`} />
                <span className="conn-source">{a.source_name || '—'}</span>
                <span className="conn-title">{a.title || '(no title)'}</span>
                <time className="conn-date">
                  {a.published_at ? new Date(a.published_at).toLocaleDateString('en-GB') : ''}
                </time>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
