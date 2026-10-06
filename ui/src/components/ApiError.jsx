// Inline banner for a failed API call (renders nothing when there is no error).
export default function ApiError({ error, onRetry }) {
  if (!error) return null
  return (
    <div className="api-error" role="alert">
      <span>{error.message || String(error)}</span>
      {onRetry && <button className="btn btn-ghost btn-xs" onClick={onRetry}>Retry</button>}
    </div>
  )
}
