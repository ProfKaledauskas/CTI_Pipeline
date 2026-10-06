import { useApi } from '../api.js'
import ApiError from './ApiError.jsx'
import { confClass } from './iocFormat.js'

const DATE_FMT = { day: 'numeric', month: 'short', year: 'numeric' }

// Drill-down: the articles that cite a given IOC (type + value). Used to link a
// feed IOC or an enriched CVE back to the articles it appears in.
export default function IndicatorArticles({ type, value }) {
  const params = new URLSearchParams({ type, value, limit: 25 })
  const { data: rows, error, loading, reload } = useApi(`/api/indicators/articles?${params}`)

  if (error) return <ApiError error={error} onRetry={reload} />
  if (loading || rows === null) return <div className="drill-loading"><span className="spinner" /></div>
  if (rows.length === 0) return <div className="drill-empty">No article mentions.</div>

  return (
    <div className="drill-list">
      {rows.map(a => (
        <div key={a.id} className="drill-item">
          <span className={`dot dot-enriched`} />
          <span className="drill-source">{a.source_name || '—'}</span>
          <a className="drill-title" href={a.url} target="_blank" rel="noopener">
            {a.title || '(no title)'}
          </a>
          <time className="drill-date">
            {a.published_at ? new Date(a.published_at).toLocaleDateString('en-GB', DATE_FMT) : '—'}
          </time>
          {a.confidence != null && (
            <span className={`drill-conf conf-pill-${confClass(a.confidence)}`} title="Extraction confidence">
              {a.confidence}
            </span>
          )}
        </div>
      ))}
    </div>
  )
}
