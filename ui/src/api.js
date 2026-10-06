import { useState, useEffect, useCallback } from 'react'

// One place for talking to the FastAPI backend. Failed requests throw an Error
// carrying the server's `detail` message, so views can show what went wrong
// instead of silently rendering nothing.

async function parse(res) {
  const body = await res.json().catch(() => null)
  if (!res.ok) {
    const detail = body && typeof body.detail === 'string' ? body.detail : res.statusText
    throw new Error(`${detail || 'Request failed'} (HTTP ${res.status})`)
  }
  return body
}

export async function getJson(url, init) {
  return parse(await fetch(url, init))
}

// POST / PATCH / DELETE with an optional JSON body.
export async function sendJson(method, url, body) {
  const init = { method }
  if (body !== undefined) {
    init.headers = { 'Content-Type': 'application/json' }
    init.body = JSON.stringify(body)
  }
  return parse(await fetch(url, init))
}

// Fetch JSON from `url` whenever it changes (pass null to skip). The previous
// data stays visible while a new request is in flight, responses for an
// outdated url are dropped, and `reload()` refetches the current one.
export function useApi(url) {
  const [nonce, setNonce] = useState(0)
  const key = url ? `${nonce} ${url}` : null
  const [result, setResult] = useState({ key: null, data: null, error: null })

  useEffect(() => {
    if (!key) return
    const ctrl = new AbortController()
    getJson(url, { signal: ctrl.signal })
      .then(data => setResult({ key, data, error: null }))
      .catch(error => {
        if (error.name !== 'AbortError') setResult(r => ({ key, data: r.data, error }))
      })
    return () => ctrl.abort()
  }, [key, url])

  const reload = useCallback(() => setNonce(n => n + 1), [])
  return {
    data: result.data,
    error: result.error,
    loading: key !== null && result.key !== key,
    reload,
  }
}
