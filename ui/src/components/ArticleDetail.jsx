import { useState, useEffect } from 'react'
import { Tag } from './Tags.jsx'
import { iocTagType, confClass } from './iocFormat.js'
import { topicLabel } from './topics.js'
import CategoryEditor from './CategoryEditor.jsx'
import './ArticleDetail.css'

export default function ArticleDetail({ articleId, taxonomy, onCategoriesSaved, onDelete, onOpenArticle, onOpenIncident }) {
  const [article, setArticle] = useState(null)
  const [loading, setLoading] = useState(true)
  const [editingCats, setEditingCats] = useState(false)
  const [conn, setConn] = useState(null)
  const [connLoading, setConnLoading] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      const r = await fetch(`/api/articles/${articleId}`)
      if (r.ok) setArticle(await r.json())
    } catch {}
    setLoading(false)
  }

  useEffect(() => { load() }, [articleId])

  // Related intelligence (Connections). Refetched whenever the article changes,
  // including when the reader clicks through to a related article.
  useEffect(() => {
    let alive = true
    setConn(null)
    setConnLoading(true)
    fetch(`/api/articles/${articleId}/connections`)
      .then(r => r.ok ? r.json() : null)
      .then(d => { if (alive) { setConn(d); setConnLoading(false) } })
      .catch(() => { if (alive) setConnLoading(false) })
    document.querySelector('.feed-detail-scroll')?.scrollTo(0, 0)
    return () => { alive = false }
  }, [articleId])

  if (loading) return <div className="detail-loading"><span className="spinner" /></div>
  if (!article) return <div className="detail-loading">Failed to load.</div>

  const a = article
  const cat = a.categories || {}
  // AI attribution confidence (0-1) per label + overall; absent on
  // keyword-labeled / not-yet-relabeled articles.
  const conf = cat.confidence || {}
  const confFor = (type, label) => {
    const m = type === 'group' ? conf.actors
      : type === 'sector' ? conf.sectors : conf.countries
    const v = m && m[label]
    return typeof v === 'number' ? v : null
  }
  const confBand = v => (v >= 0.7 ? 'hi' : v >= 0.4 ? 'mid' : 'lo')
  const ind = a.indicators || {}
  const url = a.canonical_url || a.url
  const source = a.source_name || a.source_domain || 'Unknown'

  const pubDate = a.published_at ? new Date(a.published_at).toLocaleString('en-GB') : '—'

  // Per-IOC records (confidence + provenance) from the normalized tables;
  // fall back to the flat blob if enrichment hasn't populated them yet.
  const rich = Array.isArray(a.rich_indicators) ? a.rich_indicators : []
  const flatInd = [
    ...(ind.cves   || []).map(v => ({ type: 'cve',   value: v })),
    ...(ind.ips    || []).map(v => ({ type: 'ipv4',  value: v })),
    ...(ind.hashes || []).map(v => ({ type: 'sha256', value: v })),
    ...(ind.emails || []).map(v => ({ type: 'email', value: v })),
  ]
  const iocs = rich.length > 0 ? rich : flatInd

  const snips = a.category_snippets || {}
  const snipEntries = [
    ...Object.entries(snips.countries || {}).map(([k, v]) => ({ label: k, text: v?.text ?? v, match: v?.match, type: 'country' })),
    ...Object.entries(snips.sectors   || {}).map(([k, v]) => ({ label: k, text: v?.text ?? v, match: v?.match, type: 'sector'  })),
    ...Object.entries(snips.groups    || {}).map(([k, v]) => ({ label: k, text: v?.text ?? v, match: v?.match, type: 'group'   })),
  ]

  const links = Array.isArray(a.outbound_links) ? a.outbound_links : []
  const topics = Array.isArray(a.topics) ? a.topics : []

  return (
    <div className="article-detail">
      {/* Header */}
      <div className="detail-header">
        <div className="detail-meta-row">
          <span className={`dot dot-${a.status}`} />
          <span className="detail-source">{source}</span>
          <span className="detail-date">{pubDate}</span>
          <span className={`tag tag-status tag-status-${a.status}`}>{a.status}</span>
          <a
            className="btn detail-export"
            href={`/api/articles/${a.id}/stix`}
            title="Download a STIX 2.1 bundle for this article"
          >⤓ Export STIX</a>
          {onDelete && (
            <button
              className="btn detail-delete"
              title="Delete this article"
              onClick={() => { if (confirm('Delete this article?')) onDelete() }}
            >🗑 Delete</button>
          )}
        </div>
        <h2 className="detail-title">{a.title || '(no title)'}</h2>
        <a className="detail-url" href={url} target="_blank" rel="noopener">{url}</a>
      </div>

      {/* Topics — the intelligence relevance labels */}
      {topics.length > 0 && (
        <section className="detail-section">
          <h4 className="section-title">Topics</h4>
          <div className="detail-chips">
            {topics.map(t => <Tag key={t} type={t}>{topicLabel(t)}</Tag>)}
          </div>
        </section>
      )}

      {/* Summary — AI-written when available, else the source's own blurb */}
      {(a.ai_summary || a.summary) && (
        <section className="detail-section">
          <h4 className="section-title">
            Summary
            {a.ai_summary && <span className="ai-badge" title="Generated by AI from the full article">AI</span>}
          </h4>
          <p className="detail-summary">{(a.ai_summary || a.summary).replace(/<[^>]+>/g, '')}</p>
        </section>
      )}

      {/* Categories */}
      <section className="detail-section">
        <div className="section-header">
          <h4 className="section-title">Categories</h4>
          {typeof conf.overall === 'number' && (
            <span className={`cat-overall cat-conf-${confBand(conf.overall)}`}
              title="AI overall confidence in the labels">
              {Math.round(conf.overall * 100)}% confidence
            </span>
          )}
          {a.categories_reviewed && <span className="reviewed-badge">✓ Reviewed</span>}
          <button className="btn btn-ghost btn-xs" onClick={() => setEditingCats(v => !v)}>
            {editingCats ? '✕ Close' : '✎ Edit'}
          </button>
        </div>

        {editingCats ? (
          <CategoryEditor
            article={a}
            taxonomy={taxonomy}
            onSaved={() => { setEditingCats(false); load(); onCategoriesSaved() }}
            onCancel={() => setEditingCats(false)}
          />
        ) : (
          <div className="detail-chips">
            {[...(cat.countries || []).map(v => ({ type: 'country', v })),
               ...(cat.sectors   || []).map(v => ({ type: 'sector',  v })),
               ...(cat.groups    || []).map(v => ({ type: 'group',   v }))
             ].map((c, i) => {
               const cf = confFor(c.type, c.v)
               return (
                 <span key={i} className="cat-chip">
                   <Tag type={c.type}>{c.v}</Tag>
                   {cf != null && (
                     <span className={`cat-conf cat-conf-${confBand(cf)}`}
                       title="AI confidence in this label">
                       {Math.round(cf * 100)}
                     </span>
                   )}
                 </span>
               )
             })}
            {!cat.countries?.length && !cat.sectors?.length && !cat.groups?.length && (
              <span className="no-data">{a.categories_processed ? 'No categories matched.' : 'Pending categorization.'}</span>
            )}
          </div>
        )}
      </section>

      {/* Indicators — per-IOC confidence + enrichment / feed provenance */}
      {iocs.length > 0 && (
        <section className="detail-section">
          <h4 className="section-title">
            Threat Indicators <span className="section-count">{iocs.length}</span>
          </h4>
          <div className="ioc-table">
            {iocs.map((x, i) => (
              <IocRow key={i} x={x} currentId={a.id} onOpenArticle={onOpenArticle} />
            ))}
          </div>
        </section>
      )}

      {/* Evidence */}
      {snipEntries.length > 0 && (
        <section className="detail-section">
          <h4 className="section-title">Evidence</h4>
          <div className="snippet-list">
            {snipEntries.map((e, i) => {
              const matchWord = e.match || e.label
              const escaped = matchWord.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
              const re = new RegExp(`(${escaped})`, 'i')
              const parts = e.text.split(re)
              const content = parts.length > 1
                ? parts.map((p, j) => re.test(p)
                    ? <mark key={j} className={`snip-mark snip-mark-${e.type}`}>{p}</mark>
                    : p)
                : e.text
              return (
                <div key={i} className={`snippet-row snippet-row-${e.type}`}>
                  <Tag type={e.type}>{e.label}</Tag>
                  <span className="snippet-text">{content}</span>
                </div>
              )
            })}
          </div>
        </section>
      )}

      {/* Cited links */}
      {links.length > 0 && (
        <section className="detail-section">
          <h4 className="section-title">Cited Sources</h4>
          <div className="cited-list">
            {links.map((l, i) => (
              <div key={i} className="cited-row">
                <span className="cited-domain">{l.domain}</span>
                <a className="cited-anchor" href={l.url} target="_blank" rel="noopener">{l.anchor || l.url}</a>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Connections — related intelligence pulled from shared actors, shared
          indicators, and incident membership. */}
      <div className="detail-related">
        <div className="detail-related-head">Connections</div>

        <section className="detail-section detail-related-section">
          <h4 className="section-title">
            Similar Articles
            {conn?.similar?.length > 0 && <span className="section-count">{conn.similar.length}</span>}
          </h4>
          {connLoading ? (
            <div className="related-empty"><span className="spinner" /></div>
          ) : conn?.similar?.length > 0 ? (
            <ConnList items={conn.similar} onOpen={onOpenArticle} />
          ) : (
            <RelatedEmpty text="No other article shares a threat actor with this one." />
          )}
        </section>

        <section className="detail-section detail-related-section">
          <h4 className="section-title">
            Articles Sharing IOCs
            {conn?.shared_iocs?.length > 0 && <span className="section-count">{conn.shared_iocs.length}</span>}
          </h4>
          {connLoading ? (
            <div className="related-empty"><span className="spinner" /></div>
          ) : conn?.shared_iocs?.length > 0 ? (
            <ConnList items={conn.shared_iocs} onOpen={onOpenArticle} showShared />
          ) : (
            <RelatedEmpty text="No other article cites the same indicators." />
          )}
        </section>

        <section className="detail-section detail-related-section">
          <h4 className="section-title">Appears in Incidents</h4>
          {connLoading ? (
            <div className="related-empty"><span className="spinner" /></div>
          ) : conn?.incident ? (
            <button
              className="conn-incident conn-incident-btn"
              onClick={() => onOpenIncident && onOpenIncident(conn.incident.id)}
              title="Open this incident"
            >
              <span className="conn-incident-icon">🎯</span>
              <span className="conn-incident-title">
                {conn.incident.title || `Incident #${conn.incident.id}`}
              </span>
              <span className="conn-incident-meta">
                {conn.incident.article_count} articles · {conn.incident.source_count} sources
              </span>
            </button>
          ) : (
            <RelatedEmpty text="Not part of any incident cluster yet." />
          )}
        </section>
      </div>
    </div>
  )
}

function RelatedEmpty({ text }) {
  return (
    <div className="related-empty">
      <span className="related-empty-icon">🔗</span>
      <span>{text}</span>
    </div>
  )
}

// A list of related articles. Clicking one opens it in place (onOpen).
function ConnList({ items, onOpen, showShared }) {
  return (
    <div className="conn-list">
      {items.map(a => (
        <button
          key={a.id}
          className="conn-item"
          onClick={() => onOpen && onOpen(a.id)}
          title="Open this article"
        >
          <span className="dot dot-enriched" />
          <span className="conn-source">{a.source_name || '—'}</span>
          <span className="conn-title">{a.title || '(no title)'}</span>
          {showShared && a.shared != null && (
            <span className="badge badge-corr" title={`${a.shared} shared indicator${a.shared !== 1 ? 's' : ''}`}>×{a.shared}</span>
          )}
          <time className="conn-date">
            {a.published_at ? new Date(a.published_at).toLocaleDateString('en-GB') : ''}
          </time>
        </button>
      ))}
    </div>
  )
}

// One indicator row: type, value, provenance badges, and a confidence meter.
// When the IOC is corroborated (cited in more than one article), the row is
// expandable — click it to list the other articles/sources that cite it.
function IocRow({ x, currentId, onOpenArticle }) {
  const [open, setOpen] = useState(false)
  const conf = Number.isFinite(x.confidence) ? x.confidence : null
  const feeds = Array.isArray(x.feeds) ? x.feeds : []
  const feedTitle = feeds.map(f => f.feed).join(', ')
  const epssPct = x.epss != null ? Math.round(x.epss * 100) : null
  const corroborated = x.article_count > 1

  return (
    <div className={`ioc-row-wrap ${open ? 'open' : ''}`}>
      <div
        className={`ioc-row ${corroborated ? 'ioc-row-clickable' : ''}`}
        onClick={corroborated ? () => setOpen(o => !o) : undefined}
        title={corroborated ? 'Show other articles citing this indicator' : undefined}
      >
        <span
          className={`row-caret ${open ? 'open' : ''}`}
          style={{ visibility: corroborated ? 'visible' : 'hidden' }}
        >▸</span>
        <Tag type={iocTagType(x.type)}>{x.type}</Tag>
        <span className="ioc-value" title={x.value}>{x.value}</span>
        <span className="ioc-badges">
          {x.in_kev && <span className="badge badge-kev" title="CISA Known Exploited">KEV</span>}
          {epssPct != null && <span className="badge badge-epss" title="EPSS exploit probability">EPSS {epssPct}%</span>}
          {x.cvss_score != null && <span className="badge badge-cvss" title="CVSS score">CVSS {x.cvss_score}</span>}
          {feeds.length > 0 && <span className="badge badge-feed" title={`Structured feed: ${feedTitle}`}>FEED</span>}
          {corroborated && <span className="badge badge-corr" title={`Cited in ${x.article_count} articles`}>×{x.article_count}</span>}
          {x.defanged && <span className="badge badge-defang" title="Author defanged this IOC">defanged</span>}
        </span>
        {conf != null && (
          <span className={`conf conf-${confClass(conf)}`} title="Extraction confidence">
            <span className="conf-bar"><span className="conf-fill" style={{ width: `${conf}%` }} /></span>
            <span className="conf-num">{conf}</span>
          </span>
        )}
      </div>
      {open && (
        <IocCitations
          type={x.type}
          value={x.value}
          currentId={currentId}
          onOpenArticle={onOpenArticle}
        />
      )}
    </div>
  )
}

// The other articles/sources that cite a given indicator. Reuses the shared
// /api/indicators/articles drill-down endpoint; the current article is dropped.
function IocCitations({ type, value, currentId, onOpenArticle }) {
  const [rows, setRows] = useState(null)

  useEffect(() => {
    let alive = true
    const p = new URLSearchParams({ type, value, limit: 25 })
    fetch(`/api/indicators/articles?${p}`)
      .then(r => r.ok ? r.json() : [])
      .then(d => { if (alive) setRows(Array.isArray(d) ? d : []) })
      .catch(() => { if (alive) setRows([]) })
    return () => { alive = false }
  }, [type, value])

  if (rows === null) return <div className="ioc-cite ioc-cite-loading"><span className="spinner" /></div>
  const others = rows.filter(a => a.id !== currentId)
  if (others.length === 0) return <div className="ioc-cite ioc-cite-empty">No other article cites this indicator.</div>

  return (
    <div className="ioc-cite conn-list">
      {others.map(a => (
        <button
          key={a.id}
          className="conn-item"
          onClick={() => onOpenArticle && onOpenArticle(a.id)}
          title="Open this article"
        >
          <span className="dot dot-enriched" />
          <span className="conn-source">{a.source_name || '—'}</span>
          <span className="conn-title">{a.title || '(no title)'}</span>
          {a.confidence != null && (
            <span className={`drill-conf conf-pill-${confClass(a.confidence)}`}>{a.confidence}</span>
          )}
          <time className="conn-date">
            {a.published_at ? new Date(a.published_at).toLocaleDateString('en-GB') : ''}
          </time>
        </button>
      ))}
    </div>
  )
}
