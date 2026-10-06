import { useState } from 'react'
import { useApi } from '../api.js'
import ApiError from './ApiError.jsx'
import { Tag } from './Tags.jsx'
import { iocTagType } from './iocFormat.js'
import './IntelViews.css'

const PAGE_SIZE = 50

const fmt = s => s ? new Date(s).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '—'

// Incidents: clusters of articles about the same event/campaign, formed by
// shared IOCs + actor/CVE overlap in a time window. Same interaction as the
// Feed — a grid of boxes; click one to open it full-page.
export default function IncidentsView({ onOpenArticle, openIncidentId }) {
  const [page, setPage] = useState(1)
  // The open incident: { id, preview } where preview is its grid card (shown
  // until the full record loads). Arriving from an article's "Appears in
  // Incidents" opens that incident straight away, by id.
  const [selected, setSelected] = useState(
    openIncidentId != null ? { id: openIncidentId, preview: null } : null
  )

  const params = new URLSearchParams({ page, page_size: PAGE_SIZE })
  const { data, error, loading, reload } = useApi(`/api/incidents?${params}`)
  const rows = data?.incidents ?? []
  const total = data?.total ?? 0
  const totalPages = Math.ceil(total / PAGE_SIZE)

  if (selected) {
    return (
      <IncidentPage
        id={selected.id}
        preview={selected.preview}
        onBack={() => setSelected(null)}
        onOpenArticle={onOpenArticle}
      />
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

      <ApiError error={error} onRetry={reload} />

      <div className="incidents-grid-body">
        {loading && rows.length === 0 ? (
          <div className="intel-empty" style={{ padding: 40 }}><span className="spinner" /></div>
        ) : rows.length === 0 ? (
          <div className="intel-empty">No incidents yet. Clustering runs periodically while the pipeline is running.</div>
        ) : (
          <div className="incidents-grid">
            {rows.map(inc => {
              const actors = inc.top_actors || []
              const cves = inc.top_cves || []
              return (
                <button key={inc.id} className="incident-card" onClick={() => setSelected({ id: inc.id, preview: inc })}>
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
          <button className="btn btn-ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>← Prev</button>
          <span className="page-info">Page {page} of {totalPages}</span>
          <button className="btn btn-ghost" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>Next →</button>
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

// Full-page incident with a back arrow (mirrors the Feed).
function IncidentPage({ id, preview, onBack, onOpenArticle }) {
  const { data, error, reload } = useApi(`/api/incidents/${id}`)
  const inc = data ?? preview

  return (
    <div className="feed-detail-page">
      <div className="feed-detail-bar">
        <button className="feed-back-btn" onClick={onBack}>
          <span className="feed-back-arrow">←</span> Back to incidents
        </button>
      </div>
      <div className="feed-detail-scroll">
        <div className="incident-page">
          <ApiError error={error} onRetry={reload} />
          {inc ? (
            <>
              <h2 className="incident-page-title">{inc.title || `Incident #${inc.id}`}</h2>
              <div className="incident-page-meta">
                <span><strong>{inc.article_count}</strong> articles</span>
                <span><strong>{inc.source_count}</strong> sources</span>
                <span>{fmt(inc.first_seen_at)} – {fmt(inc.last_seen_at)}</span>
              </div>
              {inc.description && (
                <p className="incident-page-desc">
                  <span className="ai-badge">AI</span>
                  {inc.description}
                </p>
              )}
              <IncidentDetail
                keyIocs={inc.key_iocs}
                actors={inc.top_actors}
                cves={inc.top_cves}
                articles={data?.articles ?? null}
                onOpenArticle={onOpenArticle}
              />
            </>
          ) : !error && <div className="drill-loading"><span className="spinner" /></div>}
        </div>
      </div>
    </div>
  )
}

function IncidentDetail({ keyIocs, actors, cves, articles, onOpenArticle }) {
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
