# Pipeline Information Flow

---

### INPUTS

```
working_sources.txt          urls_without_rss.txt
(feed/atom URLs)             (site base URLs, no feed)
       │                            │
       ▼                            ▼
register_feed_endpoints()    register_sitemap_sources()
upsert → discovery_endpoints  upsert → sources
         endpoint_type='feed'         (no endpoint yet — sitemap
                                       discovery runs later)
```

---

### PHASE 1 — FEED INGESTION

```
discovery_endpoints (type='feed')
       │
       │  HTTP GET feed URL
       ▼
  feedparser.parse()  ← feeds.py
       │
       ├─ site_url, site_title  →  upsert → sources table
       │
       └─ per entry: url, title, summary, published_at
               │
               ▼
        article_filter_reason()  ← relevance.py
        (check path prefixes, blocked keywords)
               │
         pass? │  fail → skip
               ▼
        upsert → articles table
        status='discovered'
        discovered_via='feed'
```

---

### PHASE 2 — SITEMAP DISCOVERY

```
sources table  (ALL sources: from feeds + urls_without_rss.txt)
       │
       │  GET /robots.txt  →  extract Sitemap: lines
       │  fallback: GET /sitemap.xml
       ▼
  discover_sitemap_endpoints()  ← sitemaps.py
       │
       ▼
  sitemap_filter_reason()  ← relevance.py
  (check allowed/blocked sitemap keywords)
       │
  pass? │  fail → skip
       ▼
  upsert → discovery_endpoints
           endpoint_type='sitemap'
```

---

### PHASE 3 — SITEMAP INGESTION

```
discovery_endpoints (type='sitemap')
       │
       │  HTTP GET sitemap URL
       ▼
  iter_sitemap_urls()  ← sitemaps.py
       │
       ├─ sitemapindex?  →  recurse nested sitemaps
       │
       └─ urlset?  →  per <url>: loc, lastmod
               │
               ▼
        is_probably_content_url()    (filter /tag/, /page/, images, etc.)
               │
               ▼
        robots.is_allowed()  ← robots.py  ← RobotsCache (protego)
        (check Disallow rules from site's robots.txt)
               │
         pass? │  fail → skip (counted as skipped, not stored)
               ▼
        article_filter_reason()  ← relevance.py
        (path prefix + keyword rules)
               │
         pass? │  fail → skip
               ▼
        upsert → articles table
        status='discovered'
        discovered_via='sitemap'
        (no title/summary yet — only url + lastmod)
```

---

### PHASE 4 — ENRICHMENT  (runs on ALL discovered articles)

```
articles WHERE status='discovered' AND article_text IS NULL
       │
       ▼
  article_filter_reason()  ← relevance.py
  (re-check with title+summary now available from prior feed discovery)
       │
  pass? │  fail → status='filtered', not retried
       │
       ▼
  robots.is_allowed()  ← robots.py  ← RobotsCache (protego)
  (per-domain cache — robots.txt fetched once, reused for all articles)
       │
  pass? │  fail → status='filtered', reason='robots.txt disallow', not retried
       │
       │  HTTP GET article URL
       ▼
  trafilatura.extract()       ← articles.py
  trafilatura.extract_metadata()
       │
       ├─ text (main article body, no ads/nav)
       ├─ title
       ├─ canonical_url
       └─ published_at
               │
               ▼
        sha256(text)  →  find_duplicate_primary()
        duplicate? →  mark canonical_id, status='enriched', drop text copy
               │
               ▼
        extract_indicators()  ← indicators.py
        regex scan article text for:
        ├─ CVEs      (CVE-YYYY-NNNNN)
        ├─ IPs       (IPv4)
        ├─ emails
        └─ hashes    (MD5 / SHA1 / SHA256)
               │
               ▼
        UPDATE articles SET
          article_text, indicators_json,
          title, published_at, canonical_url,
          status='enriched'
```

---

### robots.txt SCOPE

`RobotsCache` is consulted only for article URLs — never for feed or sitemap endpoint URLs.

| URL type | robots.txt checked? | Reason |
|----------|-------------------|--------|
| Feed endpoint (`working_sources.txt`) | No | Manual subscription, not crawling |
| Sitemap endpoint (discovered) | No | URL came from robots.txt itself |
| Article URL from sitemap | Yes | Before upsert in Phase 3 |
| Article URL during enrichment | Yes | Before HTTP fetch in Phase 4 |

Cache is per-domain, per pipeline run. If robots.txt is unreachable, defaults to allow-all.

---

### FINAL DB STATE (articles table)

```
┌─────────────────────────────────────────────┐
│ url           canonical_url                 │
│ title         published_at                  │
│ summary       article_text                  │
│ status        indicators_json               │
│               → { cves, ips, emails, hashes}│
│ discovered_via_json  → ["feed"] or          │
│                        ["sitemap"] or        │
│                        ["feed","sitemap"]    │
└─────────────────────────────────────────────┘
```

Article status transitions:

```
discovered → enriched                    fetch + extraction success
discovered → filtered                    relevance rule or robots.txt Disallow matched
discovered → error                       fetch/extraction failure — retried next run
enriched   + canonical_id set            duplicate of another article
```
