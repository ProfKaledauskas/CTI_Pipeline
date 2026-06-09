import { useState, useEffect } from 'react'
import { Tag } from './Tags.jsx'
import CategoryEditor from './CategoryEditor.jsx'
import './ArticleDetail.css'

export default function ArticleDetail({ articleId, taxonomy, onCategoriesSaved }) {
  const [article, setArticle] = useState(null)
  const [loading, setLoading] = useState(true)
  const [editingCats, setEditingCats] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      const r = await fetch(`/api/articles/${articleId}`)
      if (r.ok) setArticle(await r.json())
    } catch {}
    setLoading(false)
  }

  useEffect(() => { load() }, [articleId])

  if (loading) return <div className="detail-loading"><span className="spinner" /></div>
  if (!article) return <div className="detail-loading">Failed to load.</div>

  const a = article
  const cat = a.categories || {}
  const ind = a.indicators || {}
  const url = a.canonical_url || a.url
  const source = a.source_name || a.source_domain || 'Unknown'

  const pubDate = a.published_at ? new Date(a.published_at).toLocaleString('en-GB') : '—'

  const allInd = [
    ...(ind.cves   || []).map(v => ({ type: 'cve',   v })),
    ...(ind.ips    || []).map(v => ({ type: 'ip',    v })),
    ...(ind.hashes || []).map(v => ({ type: 'hash',  v })),
    ...(ind.emails || []).map(v => ({ type: 'email', v })),
  ]

  const snips = a.category_snippets || {}
  const snipEntries = [
    ...Object.entries(snips.countries || {}).map(([k, v]) => ({ label: k, text: v?.text ?? v, match: v?.match, type: 'country' })),
    ...Object.entries(snips.sectors   || {}).map(([k, v]) => ({ label: k, text: v?.text ?? v, match: v?.match, type: 'sector'  })),
    ...Object.entries(snips.groups    || {}).map(([k, v]) => ({ label: k, text: v?.text ?? v, match: v?.match, type: 'group'   })),
  ]

  const links = Array.isArray(a.outbound_links) ? a.outbound_links : []

  return (
    <div className="article-detail">
      {/* Header */}
      <div className="detail-header">
        <div className="detail-meta-row">
          <span className={`dot dot-${a.status}`} />
          <span className="detail-source">{source}</span>
          <span className="detail-date">{pubDate}</span>
          <span className={`tag tag-status`}>{a.status}</span>
        </div>
        <h2 className="detail-title">{a.title || '(no title)'}</h2>
        <a className="detail-url" href={url} target="_blank" rel="noopener">{url}</a>
      </div>

      {/* Summary */}
      {a.summary && (
        <section className="detail-section">
          <p className="detail-summary">{a.summary.replace(/<[^>]+>/g, '')}</p>
        </section>
      )}

      {/* Categories */}
      <section className="detail-section">
        <div className="section-header">
          <h4 className="section-title">Categories</h4>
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
             ].map((c, i) => <Tag key={i} type={c.type}>{c.v}</Tag>)}
            {!cat.countries?.length && !cat.sectors?.length && !cat.groups?.length && (
              <span className="no-data">{a.categories_processed ? 'No categories matched.' : 'Pending categorization.'}</span>
            )}
          </div>
        )}
      </section>

      {/* Indicators */}
      {allInd.length > 0 && (
        <section className="detail-section">
          <h4 className="section-title">Threat Indicators</h4>
          <div className="detail-chips">
            {allInd.map((c, i) => <Tag key={i} type={c.type}>{c.v}</Tag>)}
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
    </div>
  )
}
