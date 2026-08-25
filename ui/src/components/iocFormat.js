// Shared IOC display helpers used by ArticleDetail, FeedsView and CvesView.

// Map a stored ioc_type (iocsearcher taxonomy) to a Tag CSS class.
export function iocTagType(t) {
  if (!t) return 'ioc'
  if (t === 'cve') return 'cve'
  if (t.startsWith('ip')) return 'ip'          // ipv4, ipv6, ipv4-cidr
  if (t === 'sha256' || t === 'sha1' || t === 'md5') return 'hash'
  if (t === 'email') return 'email'
  if (t === 'domain') return 'domain'
  if (t === 'url') return 'url'
  if (t === 'ttp') return 'ttp'
  if (t === 'registry') return 'registry'
  if (t === 'bitcoin' || t === 'ethereum' || t === 'monero' || t === 'zcash')
    return 'crypto'
  return 'ioc'
}

// Confidence buckets: high (>=70), medium (>=40), low.
export function confClass(c) {
  if (c >= 70) return 'hi'
  if (c >= 40) return 'mid'
  return 'lo'
}

// Format an EPSS probability (0..1) as a percentage string.
export function epssPct(v) {
  return v == null ? null : `${Math.round(v * 100)}%`
}
