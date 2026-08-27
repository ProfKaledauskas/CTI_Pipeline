import { useState, useEffect, useCallback, Fragment } from 'react'
import IndicatorArticles from './IndicatorArticles.jsx'
import './IntelViews.css'

const PAGE_SIZE = 50

// Enriched CVEs: EPSS exploit probability + CISA KEV flag, ranked by risk.
// Each row shows whether the CVE also came from a structured feed and how many
// of our own articles mention it; expanding lists those articles.
export default function CvesView() {
  const [rows, setRows] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [q, setQ] = useState('')
  const [kevOnly, setKevOnly] = useState(false)
  const [loading, setLoading] = useState(false)
  const [expanded, setExpanded] = useState(null)

  const load = useCallback(async (pg = 1) => {
    setLoading(true)
    const p = new URLSearchParams({ page: pg, page_size: PAGE_SIZE })
    if (q) p.set('q', q)
    if (kevOnly) p.set('kev_only', 'true')
    try {
      const r = await fetch(`/api/cves?${p}`)
      if (r.ok) {
        const d = await r.json()
        setRows(d.cves)
        setTotal(d.total)
        setPage(pg)
      }
    } catch {}
    setLoading(false)
  }, [q, kevOnly])

  useEffect(() => { load(1) }, [q, kevOnly])

  const totalPages = Math.ceil(total / PAGE_SIZE)

  return (
    <div className="intel-view">
      <div className="intel-header">
        <div>
          <h2 className="intel-title">Enriched CVEs</h2>
          <p className="intel-sub">EPSS exploit probability + CISA KEV, highest risk first.</p>
        </div>
        <span className="intel-count">{loading ? <span className="spinner" /> : `${total.toLocaleString()} CVEs`}</span>
      </div>

      <div className="intel-toolbar">
        <input
          className="intel-search"
          placeholder="Search CVE id…"
          defaultValue={q}
          onKeyDown={e => { if (e.key === 'Enter') setQ(e.target.value.trim()) }}
        />
        <label className="intel-toggle">
          <input type="checkbox" checked={kevOnly} onChange={e => setKevOnly(e.target.checked)} />
          KEV only
        </label>
      </div>

      <div className="intel-table-wrap">
        <table className="intel-table">
          <thead>
            <tr>
              <th>CVE</th><th>Risk</th><th>EPSS</th><th>CVSS</th>
              <th>Sources</th><th>Articles</th><th></th>
            </tr>
          </thead>
          <tbody>
            {rows.map(c => {
              const open = expanded === c.cve
              const epss = c.epss != null ? Math.round(c.epss * 100) : null
              const expandable = c.article_count > 0
              return (
                <Fragment key={c.cve}>
                  <tr
                    className={open ? 'row-open' : ''}
                    onClick={() => { if (expandable) setExpanded(open ? null : c.cve) }}
                    style={{ cursor: expandable ? 'pointer' : 'default' }}
                  >
                    <td className="mono">
                      <span className={`row-caret ${open ? 'open' : ''}`}
                        style={{ marginRight: 6, visibility: expandable ? 'visible' : 'hidden' }}>▸</span>
                      {c.cve}
                    </td>
                    <td>
                      {c.in_kev && <span className="badge badge-kev">KEV</span>}
                      {!c.in_kev && epss != null && epss >= 50 && <span className="badge badge-warn">high</span>}
                      {!c.in_kev && (epss == null || epss < 50) && <span className="dim">—</span>}
                    </td>
                    <td>{epss != null ? <span className={`epss epss-${epss >= 50 ? 'hi' : epss >= 10 ? 'mid' : 'lo'}`}>{epss}%</span> : <span className="dim">—</span>}</td>
                    <td>{c.cvss_score != null ? c.cvss_score : <span className="dim">—</span>}</td>
                    <td>{c.from_feed ? <span className="badge badge-feed" title="Also from a structured feed (e.g. CISA KEV)">FEED</span> : <span className="dim">—</span>}</td>
                    <td>
                      {expandable
                        ? <span className="link-btn">{c.article_count} article{c.article_count !== 1 ? 's' : ''}</span>
                        : <span className="dim">0</span>}
                    </td>
                    <td>
                      <a className="btn btn-ghost btn-xs" href={`https://nvd.nist.gov/vuln/detail/${c.cve}`} target="_blank" rel="noopener" onClick={e => e.stopPropagation()}>NVD ↗</a>
                    </td>
                  </tr>
                  {open && (
                    <tr className="drill-row">
                      <td colSpan={7}>
                        <IndicatorArticles type="cve" value={c.cve} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              )
            })}
            {rows.length === 0 && !loading && (
              <tr><td colSpan={7} className="intel-empty">No enriched CVEs yet.</td></tr>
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
