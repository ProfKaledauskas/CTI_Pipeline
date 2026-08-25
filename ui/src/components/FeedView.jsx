import { useState, useEffect, useCallback, useRef } from 'react'
import ArticleCard from './ArticleCard.jsx'
import ArticleDetail from './ArticleDetail.jsx'
import FilterBar from './FilterBar.jsx'
import './FeedView.css'

const LIST_MIN = 240
const LIST_MAX = 700
const LIST_DEFAULT = 420

export default function FeedView({ taxonomy, onStatsChange }) {
  const [articles, setArticles] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize] = useState(20)
  const [loading, setLoading] = useState(false)
  const [selectedId, setSelectedId] = useState(null)
  const [query, setQuery] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [listWidth, setListWidth] = useState(LIST_DEFAULT)
  const debounceRef = useRef(null)
  const dragging = useRef(false)
  const startX = useRef(0)
  const startW = useRef(0)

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

  const onDragStart = useCallback((e) => {
    dragging.current = true
    startX.current = e.clientX
    startW.current = listWidth
    document.body.style.cursor = 'ew-resize'
    document.body.style.userSelect = 'none'
  }, [listWidth])

  useEffect(() => {
    const onMove = (e) => {
      if (!dragging.current) return
      const delta = e.clientX - startX.current
      setListWidth(Math.min(LIST_MAX, Math.max(LIST_MIN, startW.current + delta)))
    }
    const onUp = () => {
      dragging.current = false
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }
    window.addEventListener('mousemove', onMove)
    window.addEventListener('mouseup', onUp)
    return () => {
      window.removeEventListener('mousemove', onMove)
      window.removeEventListener('mouseup', onUp)
    }
  }, [])

  const handleSearchInput = (val) => {
    setSearchInput(val)
    clearTimeout(debounceRef.current)
    debounceRef.current = setTimeout(() => setQuery(val.trim()), 400)
  }

  const handleDelete = async (id) => {
    await fetch(`/api/articles/${id}`, { method: 'DELETE' })
    setArticles(prev => prev.filter(a => a.id !== id))
    if (selectedId === id) setSelectedId(null)
    onStatsChange()
  }

  const totalPages = Math.ceil(total / pageSize)

  return (
    <div className="feed-shell">
      {/* Left column: search + filters + list */}
      <div className="feed-list-col" style={{ width: listWidth }}>
        <div className="feed-topbar">
          <div className="feed-search-wrap">
            <svg className="search-icon" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8">
              <circle cx="9" cy="9" r="6" /><path d="M15 15l-3.5-3.5" />
            </svg>
            <input
              className="feed-search"
              type="text"
              placeholder='Search articles, CVEs, groups…'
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
          <button className="btn btn-ghost feed-refresh-btn" onClick={() => loadFeed(page)} disabled={loading} title="Refresh feed">↻ Refresh</button>
        </div>

        <FilterBar filters={filters} setFilters={setFilters} taxonomy={taxonomy} />

        <div className="feed-list-body">
          {loading && articles.length === 0 ? (
            <div className="feed-empty"><span className="spinner" /></div>
          ) : articles.length === 0 ? (
            <div className="feed-empty">No articles found.</div>
          ) : (
            <>
              <div className="feed-list">
                {articles.map(a => (
                  <ArticleCard
                    key={a.id}
                    article={a}
                    selected={selectedId === a.id}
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

      <div className="feed-resize-handle" onMouseDown={onDragStart} title="Drag to resize" />

      {/* Right column: detail spans full height */}
      <div className="feed-detail-col">
        {selectedId ? (
          <ArticleDetail
            key={selectedId}
            articleId={selectedId}
            taxonomy={taxonomy}
            onCategoriesSaved={onStatsChange}
          />
        ) : (
          <div className="detail-empty">
            <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.2">
              <path d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
            </svg>
            <p>Select an article to read</p>
          </div>
        )}
      </div>
    </div>
  )
}
