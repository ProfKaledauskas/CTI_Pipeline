import { useState, Fragment } from 'react'
import { useApi } from '../api.js'
import ApiError from './ApiError.jsx'
import { Tag } from './Tags.jsx'
import { iocTagType } from './iocFormat.js'
import IndicatorArticles from './IndicatorArticles.jsx'
import './IntelViews.css'

const PAGE_SIZE = 50

// Structured IOC feeds (CISA KEV, abuse.ch, Spamhaus, ...): pre-typed, labeled
// indicators. Left rail picks a feed; the table shows its IOCs, and any IOC our
// own articles also cite ("×N articles") can be expanded to those articles.
export default function FeedsView() {
  const [feed, setFeed] = useState('')          // '' = all feeds
  const [page, setPage] = useState(1)
  const [q, setQ] = useState('')
  const [expanded, setExpanded] = useState(null)

  const feedList = useApi('/api/feeds')
  const feeds = feedList.data ?? []

  const params = new URLSearchParams({ page, page_size: PAGE_SIZE })
  if (feed) params.set('feed', feed)
  if (q) params.set('q', q)
  const { data, error, loading, reload } = useApi(`/api/feeds/indicators?${params}`)
  const rows = data?.indicators ?? []
  const total = data?.total ?? 0

  // A new feed or search starts over: first page, nothing expanded.
  const selectFeed = (name) => { setFeed(name); setPage(1); setExpanded(null) }
  const search = (text) => { setQ(text); setPage(1); setExpanded(null) }

  const totalPages = Math.ceil(total / PAGE_SIZE)

  return (
    <div className="intel-view intel-view-feeds">
      <div className="intel-header">
        <div>
          <h2 className="intel-title">IOC Feeds</h2>
          <p className="intel-sub">Structured, pre-labeled indicators. "×N" means our articles cite it too.</p>
        </div>
        <span className="intel-count">{loading ? <span className="spinner" /> : `${total.toLocaleString()} IOCs`}</span>
      </div>

      <div className="feeds-body">
        {/* Feed picker rail */}
        <div className="feeds-rail">
          <button className={`feed-pill ${feed === '' ? 'active' : ''}`} onClick={() => selectFeed('')}>
            <span className="feed-name">All feeds</span>
          </button>
          {feeds.map(f => (
            <button key={f.feed_name} className={`feed-pill ${feed === f.feed_name ? 'active' : ''}`} onClick={() => selectFeed(f.feed_name)}>
              <span className="feed-name">{f.feed_name}</span>
              <span className="feed-num">{f.indicator_count.toLocaleString()}</span>
            </button>
          ))}
        </div>

        {/* IOC table */}
        <div className="feeds-main">
          <div className="intel-toolbar">
            <input
              className="intel-search"
              placeholder="Search IOC value…"
              defaultValue={q}
              onKeyDown={e => { if (e.key === 'Enter') search(e.target.value.trim()) }}
            />
          </div>

          <ApiError error={feedList.error || error} onRetry={() => { feedList.reload(); reload() }} />

          <div className="intel-table-wrap">
            <table className="intel-table">
              <thead>
                <tr>
                  <th>Type</th><th>Value</th><th>Feed</th>
                  <th>Malware / Threat</th><th>Articles</th>
                </tr>
              </thead>
              <tbody>
                {rows.map(x => {
                  const key = `${x.type}:${x.value}`
                  const open = expanded === key
                  const label = [x.malware, x.threat_type].filter(Boolean).join(' · ')
                  const expandable = x.article_count > 0
                  return (
                    <Fragment key={key}>
                      <tr
                        className={open ? 'row-open' : ''}
                        onClick={() => { if (expandable) setExpanded(open ? null : key) }}
                        style={{ cursor: expandable ? 'pointer' : 'default' }}
                      >
                        <td>
                          <span className={`row-caret ${open ? 'open' : ''}`}
                            style={{ marginRight: 6, visibility: expandable ? 'visible' : 'hidden' }}>▸</span>
                          <Tag type={iocTagType(x.type)}>{x.type}</Tag>
                        </td>
                        <td className="mono ioc-cell" title={x.value}>{x.value}</td>
                        <td><span className="badge badge-feed">{x.feed_name}</span></td>
                        <td>{label || <span className="dim">—</span>}</td>
                        <td>
                          {expandable
                            ? <span className="link-btn">×{x.article_count}</span>
                            : <span className="dim">—</span>}
                        </td>
                      </tr>
                      {open && (
                        <tr className="drill-row">
                          <td colSpan={5}><IndicatorArticles type={x.type} value={x.value} /></td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
                {rows.length === 0 && !loading && (
                  <tr><td colSpan={5} className="intel-empty">No feed indicators. Run the pipeline with IOC feeds enabled.</td></tr>
                )}
              </tbody>
            </table>
          </div>

          {totalPages > 1 && (
            <div className="intel-pagination">
              <button className="btn btn-ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>← Prev</button>
              <span className="page-info">Page {page} of {totalPages}</span>
              <button className="btn btn-ghost" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>Next →</button>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
