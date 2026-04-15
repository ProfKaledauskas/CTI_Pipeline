# Program Flow

## Detailed call tree

```
main()
├── configure_logging(LOG_LEVEL)          # JSON formatter to stdout
└── run_pipeline()
    ├── get_connection(DATABASE_DSN)
    ├── init_db(conn)
    │   └── CREATE TABLE IF NOT EXISTS:
    │       - sources
    │       - discovery_endpoints
    │       - articles
    │       - pipeline_runs
    │       - indexes (status, published_at, content_hash, canonical_id, compound)
    ├── HttpClient(timeout, impersonate, rate_limit)
    │
    ├── register_feed_endpoints(conn)
    │   ├── load_nonempty_lines(FEED_FILE)
    │   ├── normalize_url(feed_url)
    │   └── upsert_endpoint(type="feed", url=feed_url)
    │
    ├── ingest_feeds(conn, http_client)
    │   ├── list_endpoints_due(conn, "feed", FEED_FETCH_INTERVAL_SECONDS)
    │   └── for each due feed endpoint:
    │       ├── http_client.get_bytes(feed_url)        # retries on 5xx/network
    │       ├── parse_feed(content)
    │       ├── _choose_feed_source_url(endpoint_url, parsed)
    │       ├── _ensure_source(conn, source_url, name)
    │       ├── upsert_endpoint(... source_id=source.id)
    │       ├── for each feed item:
    │       │   ├── _is_same_source_domain(item.url, source_domain)
    │       │   ├── article_filter_reason(url, title, summary, source_domain)
    │       │   ├── get_article_by_url(conn, item.url)
    │       │   ├── _merge_json_list(discovered_via_json, "feed")
    │       │   ├── _merge_json_list(discovery_sources_json, endpoint.url)
    │       │   └── upsert_article(...)
    │       └── mark_endpoint_success(...) OR mark_endpoint_error(...)
    │
    ├── discover_sitemaps_for_sources(conn, http_client)
    │   ├── list_sources_due_for_sitemap_discovery(conn, SITEMAP_DISCOVERY_INTERVAL_SECONDS)
    │   └── for each due source:
    │       ├── discover_sitemap_endpoints(http_client, source.base_url)
    │       │   ├── GET {base_url}/robots.txt
    │       │   ├── parse "Sitemap:" lines
    │       │   └── fallback to {base_url}/sitemap.xml
    │       ├── for each sitemap_url:
    │       │   ├── sitemap_filter_reason(sitemap_url, source_domain)
    │       │   └── upsert_endpoint(type="sitemap", url=sitemap_url)
    │       └── mark_source_sitemap_discovery_success/error(...)
    │
    ├── ingest_sitemaps(conn, http_client)
    │   ├── list_endpoints_due(conn, "sitemap", SITEMAP_FETCH_INTERVAL_SECONDS)
    │   └── for each due sitemap endpoint:
    │       ├── iter_sitemap_urls(http_client, sitemap_url, max_urls, ...)
    │       │   ├── pending = [sitemap_url]
    │       │   └── while pending and results < max_urls:
    │       │       ├── http_client.get_bytes(current)
    │       │       ├── _decode_sitemap_bytes(...)   # handles gzip
    │       │       ├── parse XML
    │       │       ├── if sitemapindex → queue nested sitemap URLs
    │       │       ├── if urlset      → collect SitemapItem(url, lastmod_at)
    │       │       └── fallback       → _extract_plaintext_url_items(...)
    │       ├── for each sitemap item:
    │       │   ├── is_probably_content_url(item.url)
    │       │   ├── article_filter_reason(url, None, None, source_domain)
    │       │   ├── _ensure_source(conn, item.url)  # if source_id missing
    │       │   ├── _merge_json_list(..., "sitemap")
    │       │   ├── _merge_json_list(..., endpoint.url)
    │       │   └── upsert_article(...)
    │       └── mark_endpoint_success(...) OR mark_endpoint_error(...)
    │
    ├── [snapshot counts_before]
    ├── enrich_pending_articles(conn, http_client)
    │   ├── get_pending_articles(conn, ENRICH_LIMIT_PER_RUN)
    │   │   └── WHERE article_text IS NULL
    │   │         AND status IN ('discovered', 'error')
    │   │         AND error NOT LIKE 'HTTP 404%' / 'HTTP 410%' / 'FILTERED:%'
    │   │         ORDER BY published_at DESC
    │   └── for each article:
    │       ├── article_filter_reason(...)  → mark_article_filtered if matched
    │       ├── http_client.get_text(article.url)   # retries on 5xx/network
    │       ├── extract_article(html, url)
    │       │   ├── trafilatura.extract_metadata(...)
    │       │   ├── trafilatura.extract(...)
    │       │   └── normalize_url(canonical_url)
    │       ├── extract_indicators(text)
    │       │   ├── CVE regex
    │       │   ├── IPv4 regex
    │       │   ├── email regex
    │       │   └── hash regex (MD5/SHA-1/SHA-256)
    │       ├── sha256_text(text)  →  content_hash
    │       ├── find_duplicate_primary(conn, content_hash, article_id)
    │       │   ├── match found → mark_article_duplicate(canonical_id=primary.id)
    │       │   │                  article_text cleared, own URL/metadata kept
    │       │   └── no match    → mark_article_enriched(...)
    │       └── on exception    → mark_article_error(...)
    ├── [snapshot counts_after]
    │
    ├── insert_pipeline_run(conn, started_at, finished_at, duration, counts...)
    ├── logger.info("Run complete", extra={duration, per-stage counts})
    └── conn.close()
```

## Web server request flow

```
uvicorn intel_pipeline.web:app
│
├── GET /
│   └── FileResponse(web/index.html)
│
├── GET /static/*
│   └── StaticFiles(web/)  →  style.css, logic.js
│
├── GET /api/articles?q=&status=&page=&page_size=
│   ├── SELECT COUNT(*) FROM articles [WHERE ...]
│   └── SELECT a.*, s.name, s.domain FROM articles a
│         LEFT JOIN sources s
│         WHERE status=? [AND title/summary/article_text ILIKE ?]
│         ORDER BY published_at DESC
│         LIMIT ? OFFSET ?
│
├── GET /api/articles/{id}
│   ├── SELECT a.*, s.name, s.domain FROM articles a LEFT JOIN sources s WHERE a.id=?
│   └── if canonical_id set and article_text NULL:
│       └── SELECT article_text FROM articles WHERE id=canonical_id
│
└── GET /api/stats
    └── SELECT COUNT(*) FILTER (WHERE status=...) × 4 FROM articles
```

## Article state transitions

```
URL discovered
      |
      v
  status=discovered
  article_text=NULL
      |
      v
  selected for enrichment
      |
      ├── filtered by relevance rules  →  status=error, error="FILTERED:..."
      │
      ├── duplicate content found      →  status=enriched, canonical_id=<primary>,
      │                                   article_text=NULL (kept at primary),
      │                                   own URL/metadata preserved
      │
      ├── enrichment success           →  status=enriched, article_text set,
      │                                   indicators_json, content_hash
      │
      └── enrichment failure           →  status=error, error=<message>
                                          eligible for retry (except 404/410/FILTERED)
```
