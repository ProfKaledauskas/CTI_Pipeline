import { useState, useRef } from 'react'
import { useApi, sendJson } from '../api.js'
import ApiError from './ApiError.jsx'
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
  { key: 'pending',    label: 'Pending',    field: 'pending',    dot: 'pending' },
  { key: 'filtered',   label: 'Filtered',   field: 'filtered',   dot: 'filtered' },
  { key: 'error',      label: 'Errors',     field: 'error',      dot: 'error' },
  { key: 'outdated',   label: 'Outdated',   field: 'outdated',   dot: 'outdated' },
]

export default function FeedView({ taxonomy, onStatsChange, openArticleId, onOpenIncident }) {
  const [page, setPage] = useState(1)
  const pageSize = 24
  // Opens straight to a detail when arriving from another view (e.g. an
  // incident's article list); FeedView remounts on tab entry so this applies.
  const [selectedId, setSelectedId] = useState(openArticleId ?? null)
  const [query, setQuery] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [actionError, setActionError] = useState(null)
  const debounceRef = useRef(null)

  const [filters, setFilters] = useState({
    status: '', source: '', sort: '', dateFrom: '', dateTo: '',
    topic: '', country: '', sector: '', group: '',
  })

  // Any change to the filters or the search starts again from page 1.
  const updateFilters = (update) => { setFilters(update); setPage(1) }
  const search = (text) => { setQuery(text); setPage(1) }

  const params = new URLSearchParams({ page, page_size: pageSize })
  for (const [key, param] of [
    ['status', 'status'], ['source', 'source_id'], ['dateFrom', 'date_from'],
    ['dateTo', 'date_to'], ['topic', 'topic'], ['country', 'country'],
    ['sector', 'sector'], ['group', 'group'], ['sort', 'sort'],
  ]) {
    if (filters[key]) params.set(param, filters[key])
  }
  if (query) params.set('q', query)

  const feed = useApi(`/api/articles?${params}`)
  const statsApi = useApi('/api/stats')
  const articles = feed.data?.articles ?? []
  const total = feed.data?.total ?? 0
  const loading = feed.loading
  const stats = statsApi.data

  const refresh = () => { feed.reload(); statsApi.reload() }

  const handleSearchInput = (val) => {
    setSearchInput(val)
    clearTimeout(debounceRef.current)
    debounceRef.current = setTimeout(() => search(val.trim()), 400)
  }

  const handleDelete = async (id) => {
    setActionError(null)
    try {
      await sendJson('DELETE', `/api/articles/${id}`)
    } catch (err) {
      setActionError(err)
      return
    }
    if (selectedId === id) setSelectedId(null)
    refresh()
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
          setFilters={updateFilters}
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
              onKeyDown={e => { if (e.key === 'Enter') { clearTimeout(debounceRef.current); search(searchInput.trim()) }}}
            />
            {searchInput && (
              <button className="search-clear" onClick={() => { setSearchInput(''); search('') }}>✕</button>
            )}
          </div>
          <span className="feed-count">
            {loading ? <span className="spinner" /> : `${total.toLocaleString()} article${total !== 1 ? 's' : ''}`}
          </span>
          <button className="btn feed-refresh-btn" onClick={refresh} disabled={loading} title="Refresh feed">↻ Refresh</button>
        </div>

        {stats && (
          <div className="feed-stats">
            {STAT_PILLS.map(p => (
              <button
                key={p.label}
                className={`feed-stat ${filters.status === p.key ? 'active' : ''}`}
                onClick={() => updateFilters(f => ({ ...f, status: p.key }))}
                title={p.key ? `Show only ${p.label.toLowerCase()} articles` : 'Show all articles'}
              >
                {p.dot && <span className={`dot dot-${p.dot}`} />}
                <span className="feed-stat-label">{p.label}</span>
                <span className="feed-stat-val">{(stats[p.field] ?? 0).toLocaleString()}</span>
              </button>
            ))}
          </div>
        )}

        <ApiError error={feed.error || statsApi.error || actionError} onRetry={actionError ? undefined : refresh} />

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
                  <button className="btn btn-ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>← Prev</button>
                  <span className="page-info">Page {page} of {totalPages}</span>
                  <button className="btn btn-ghost" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>Next →</button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
