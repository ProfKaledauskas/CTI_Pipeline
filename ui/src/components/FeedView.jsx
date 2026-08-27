import { useState, useEffect, useCallback, useRef } from 'react'
import ArticleCard from './ArticleCard.jsx'
import ArticleDetail from './ArticleDetail.jsx'
import FilterBar from './FilterBar.jsx'
import './FeedView.css'

// Status pills under the filter — the corpus split by pipeline category.
// Clicking one filters the grid to that status (Total clears the filter).
const STAT_PILLS = [
  { key: '',           label: 'Total',      field: 'total' },
  { key: 'enriched',   label: 'Enriched',   field: 'enriched',   dot: 'enriched' },
  { key: 'discovered', label: 'Discovered', field: 'discovered', dot: 'discovered' },
  { key: 'filtered',   label: 'Filtered',   field: 'filtered',   dot: 'filtered' },
  { key: 'error',      label: 'Errors',     field: 'error',      dot: 'error' },
  { key: 'outdated',   label: 'Outdated',   field: 'outdated',   dot: 'outdated' },
]

export default function FeedView({ taxonomy, onStatsChange, openArticleId, onOpenIncident }) {
  const [articles, setArticles] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize] = useState(24)
  const [loading, setLoading] = useState(false)
  // Opens straight to a detail when arriving from another view (e.g. an
  // incident's article list); FeedView remounts on tab entry so this applies.
  const [selectedId, setSelectedId] = useState(openArticleId ?? null)
  const [query, setQuery] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [stats, setStats] = useState(null)
  const debounceRef = useRef(null)

  const loadStats = useCallback(async () => {
    try {
      const r = await fetch('/api/stats')
      if (r.ok) setStats(await r.json())
    } catch {}
  }, [])

  useEffect(() => { loadStats() }, [loadStats])

  const [filters, setFilters] = useState({
    status: '', source: '', sort: '', dateFrom: '', dateTo: '',
    topic: '', country: '', sector: '', group: '',
  })

  const loadFeed = useCallback(async (pg = 1) => {
    setLoading(true)
    const params = new URLSearchParams({ page: pg, page_size: pageSize })
    if (filters.status)   params.set('status',    filters.status)
    if (filters.source)   params.set('source_id', filters.source)
    if (filters.dateFrom) params.set('date_from', filters.dateFrom)
    if (filters.dateTo)   params.set('date_to',   filters.dateTo)
    if (filters.topic)    params.set('topic',     filters.topic)
    if (filters.country)  params.set('country',   filters.country)
    if (filters.sector)   params.set('sector',    filters.sector)
    if (filters.group)    params.set('group',     filters.group)
    if (filters.sort)     params.set('sort',      filters.sort)
    if (query)            params.set('q',         query)

    try {
      const r = await fetch(`/api/articles?${params}`)
      if (!r.ok) throw new Error(r.statusText)
      const data = await r.json()
      setArticles(data.articles)
      setTotal(data.total)
      setPage(pg)
    } catch {}
    setLoading(false)
  }, [filters, query, pageSize])

  useEffect(() => { loadFeed(1) }, [filters, query])

  const handleSearchInput = (val) => {
    setSearchInput(val)
    clearTimeout(debounceRef.current)
    debounceRef.current = setTimeout(() => setQuery(val.trim()), 400)
  }

  const handleDelete = async (id) => {
    await fetch(`/api/articles/${id}`, { method: 'DELETE' })
    setArticles(prev => prev.filter(a => a.id !== id))
    if (selectedId === id) setSelectedId(null)
    loadStats()
    onStatsChange()
  }

  const totalPages = Math.ceil(total / pageSize)

  // ── Detail mode: the clicked box takes over the whole area; a back arrow
  //    returns to the grid. ──
  if (selectedId) {
    return (
      <div className="feed-detail-page">
        <div className="feed-detail-bar">
          <button className="feed-back-btn" onClick={() => setSelectedId(null)}>
            <span className="feed-back-arrow">←</span> Back to feed
          </button>
        </div>
        <div className="feed-detail-scroll">
          <ArticleDetail
            key={selectedId}
            articleId={selectedId}
            taxonomy={taxonomy}
            onCategoriesSaved={onStatsChange}
            onDelete={() => handleDelete(selectedId)}
            onOpenArticle={setSelectedId}
            onOpenIncident={onOpenIncident}
          />
        </div>
      </div>
    )
  }

  // ── Grid mode: filters down the left, article boxes in a responsive grid. ──
  return (
    <div className="feed-shell">
      <aside className="feed-filter-rail">
        <FilterBar
          filters={filters}
          setFilters={setFilters}
          taxonomy={taxonomy}
          variant="rail"
        />
      </aside>

      <div className="feed-main">
        <div className="feed-topbar">
          <div className="feed-search-wrap">
            <svg className="search-icon" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
              <circle cx="9" cy="9" r="6" /><path d="M15 15l-3.5-3.5" />
            </svg>
            <input
              className="feed-search"
              type="text"
              placeholder="Search articles, CVEs, groups…"
              value={searchInput}
              onChange={e => handleSearchInput(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter') { clearTimeout(debounceRef.current); setQuery(searchInput.trim()) }}}
            />
            {searchInput && (
              <button className="search-clear" onClick={() => { setSearchInput(''); setQuery('') }}>✕</button>
            )}
          </div>
          <span className="feed-count">
            {loading ? <span className="spinner" /> : `${total.toLocaleString()} article${total !== 1 ? 's' : ''}`}
          </span>
          <button className="btn feed-refresh-btn" onClick={() => { loadFeed(page); loadStats() }} disabled={loading} title="Refresh feed">↻ Refresh</button>
        </div>

        {stats && (
          <div className="feed-stats">
            {STAT_PILLS.map(p => (
              <button
                key={p.label}
                className={`feed-stat ${filters.status === p.key ? 'active' : ''}`}
                onClick={() => setFilters(f => ({ ...f, status: p.key }))}
                title={p.key ? `Show only ${p.label.toLowerCase()} articles` : 'Show all articles'}
              >
                {p.dot && <span className={`dot dot-${p.dot}`} />}
                <span className="feed-stat-label">{p.label}</span>
                <span className="feed-stat-val">{(stats[p.field] ?? 0).toLocaleString()}</span>
              </button>
            ))}
          </div>
        )}

        <div className="feed-grid-body">
          {loading && articles.length === 0 ? (
            <div className="feed-empty"><span className="spinner" /></div>
          ) : articles.length === 0 ? (
            <div className="feed-empty">No articles found.</div>
          ) : (
            <>
              <div className="feed-grid">
                {articles.map(a => (
                  <ArticleCard
                    key={a.id}
                    article={a}
                    selected={false}
                    onSelect={() => setSelectedId(a.id)}
                    onDelete={() => handleDelete(a.id)}
                    query={query}
                  />
                ))}
              </div>
              {totalPages > 1 && (
                <div className="feed-pagination">
                  <button className="btn btn-ghost" disabled={page <= 1} onClick={() => loadFeed(page - 1)}>← Prev</button>
                  <span className="page-info">Page {page} of {totalPages}</span>
                  <button className="btn btn-ghost" disabled={page >= totalPages} onClick={() => loadFeed(page + 1)}>Next →</button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
