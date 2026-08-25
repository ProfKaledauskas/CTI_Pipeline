import { useState, useEffect, useCallback, Fragment } from 'react'
import { Tag } from './Tags.jsx'
import './IntelViews.css'

const PAGE_SIZE = 50

// Incidents: clusters of articles about the same event/campaign, formed by
// shared IOCs + actor/CVE overlap in a time window. Expand one to see the
// member articles and the IOCs that hold it together.
export default function IncidentsView() {
  const [rows, setRows] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(false)
  const [expanded, setExpanded] = useState(null)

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
  const fmt = s => s ? new Date(s).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '—'

  return (
    <div className="intel-view">
      <div className="intel-header">
        <div>
          <h2 className="intel-title">Incidents</h2>
          <p className="intel-sub">Article clusters — the same event or campaign seen across sources.</p>
        </div>
        <span className="intel-count">{loading ? <span className="spinner" /> : `${total.toLocaleString()} incidents`}</span>
      </div>

      <div className="intel-table-wrap">
        <table className="intel-table">
          <thead>
            <tr>
              <th>Incident</th><th>Articles</th><th>Sources</th>
              <th>Span</th><th>Actors</th><th>CVEs</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(inc => {
              const open = expanded === inc.id
              return (
                <Fragment key={inc.id}>
                  <tr className={open ? 'row-open' : ''} onClick={() => setExpanded(open ? null : inc.id)} style={{ cursor: 'pointer' }}>
                    <td className="incident-title">{inc.title || `Incident #${inc.id}`}</td>
                    <td><span className="badge badge-corr">{inc.article_count}</span></td>
                    <td>{inc.source_count}</td>
                    <td className="dim">{fmt(inc.first_seen_at)} – {fmt(inc.last_seen_at)}</td>
                    <td>
                      <div className="cell-chips">
                        {(inc.top_actors || []).slice(0, 3).map(a => <Tag key={a} type="group">{a}</Tag>)}
                      </div>
                    </td>
                    <td>
                      <div className="cell-chips">
                        {(inc.top_cves || []).slice(0, 3).map(c => <Tag key={c} type="cve">{c}</Tag>)}
                      </div>
                    </td>
                  </tr>
                  {open && (
                    <tr className="drill-row">
                      <td colSpan={6}><IncidentDetail id={inc.id} keyIocs={inc.key_iocs} /></td>
                    </tr>
                  )}
                </Fragment>
              )
            })}
            {rows.length === 0 && !loading && (
              <tr><td colSpan={6} className="intel-empty">No incidents yet. Clustering runs on the pipeline's IOC-feed cadence.</td></tr>
            )}
          </tbody>
        </table>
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

function IncidentDetail({ id, keyIocs }) {
  const [articles, setArticles] = useState(null)

  useEffect(() => {
    let alive = true
    fetch(`/api/incidents/${id}`)
      .then(r => r.ok ? r.json() : null)
      .then(d => { if (alive) setArticles(d ? d.articles : []) })
      .catch(() => { if (alive) setArticles([]) })
    return () => { alive = false }
  }, [id])

  return (
    <div className="incident-detail">
      {Array.isArray(keyIocs) && keyIocs.length > 0 && (
        <div className="incident-iocs">
          <span className="incident-iocs-label">Linked by:</span>
          {keyIocs.slice(0, 8).map((k, i) => <span key={i} className="mono incident-ioc">{k}</span>)}
        </div>
      )}
      {articles === null ? (
        <div className="drill-loading"><span className="spinner" /></div>
      ) : (
        <div className="drill-list">
          {articles.map(a => (
            <div key={a.id} className="drill-item">
              <span className={`dot dot-${a.status}`} />
              <span className="drill-source">{a.source_name || '—'}</span>
              <a className="drill-title" href={a.canonical_url || a.url} target="_blank" rel="noopener">
                {a.title || '(no title)'}
              </a>
              <time className="drill-date">
                {a.published_at ? new Date(a.published_at).toLocaleDateString('en-GB') : ''}
              </time>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
