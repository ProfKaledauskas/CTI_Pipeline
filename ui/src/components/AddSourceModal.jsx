import { useState, useEffect } from 'react'

export default function AddSourceModal({ onClose, onAdded }) {
  const [url, setUrl] = useState('')
  const [name, setName] = useState('')
  const [msg, setMsg] = useState(null)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    const onKey = e => { if (e.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])

  const submit = async () => {
    if (!url.trim()) { setMsg({ type: 'error', text: 'URL is required.' }); return }
    setLoading(true); setMsg(null)
    try {
      const r = await fetch('/api/sources', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim(), name: name.trim() }),
      })
      const data = await r.json()
      if (!r.ok) { setMsg({ type: 'error', text: data.detail || 'Failed to add source.' }); return }
      setMsg({ type: data.already_existed ? 'warn' : 'ok', text: data.already_existed
        ? `"${data.source.name}" is already registered.`
        : `"${data.source.name}" added as ${data.registered_as}.` })
      setUrl(''); setName('')
      onAdded()
    } catch (err) {
      setMsg({ type: 'error', text: 'Network error: ' + err.message })
    } finally { setLoading(false) }
  }

  return (
    <div className="modal-overlay open" onClick={e => e.target === e.currentTarget && onClose()}>
      <div className="modal">
        <div className="modal-header">
          <span className="modal-title">Add New Source</span>
          <button className="modal-close" onClick={onClose}>×</button>
        </div>
        <div className="modal-body">
          <label className="modal-label">URL <span style={{ color: 'var(--text3)', fontSize: '11px' }}>(feed or site URL)</span></label>
          <input
            className="modal-input"
            type="url"
            placeholder="https://example.com/feed.xml"
            value={url}
            onChange={e => setUrl(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && submit()}
            autoFocus
          />
          <label className="modal-label" style={{ marginTop: 12 }}>Name <span style={{ color: 'var(--text3)', fontSize: '11px' }}>(optional)</span></label>
          <input
            className="modal-input"
            type="text"
            placeholder="e.g. Krebs on Security"
            value={name}
            onChange={e => setName(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && submit()}
          />
          {msg && <div className={`modal-msg msg-${msg.type}`}>{msg.text}</div>}
        </div>
        <div className="modal-footer">
          <button className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn-primary" onClick={submit} disabled={loading}>
            {loading ? 'Adding…' : 'Add Source'}
          </button>
        </div>
      </div>
    </div>
  )
}
