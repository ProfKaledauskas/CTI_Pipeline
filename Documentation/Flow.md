# Program Flow
This showcases the operation sequence of this program

## Detailed call tree

```bash
main()
└── configure_logging(LOG_LEVEL)
└── run_pipeline()
    ├── get_connection(DATABASE_DSN)
    ├── init_db(conn)
    │   └── CREATE TABLE IF NOT EXISTS:
    │       - sources
    │       - discovery_endpoints
    │       - articles
    │       - indexes
    ├── HttpClient(timeout=REQUEST_TIMEOUT, impersonate=IMPERSONATE)

    ├── register_feed_endpoints(conn)
    │   ├── load_nonempty_lines(FEED_FILE)
    │   ├── normalize_url(feed_url)
    │   └── upsert_endpoint(endpoint_type="feed", url=feed_url)
    │
    ├── ingest_feeds(conn, http_client)
    │   ├── list_endpoints(conn, "feed")
    │   └── for each feed endpoint:
    │       ├── http_client.get_bytes(feed_url)
    │       ├── parse_feed(content)
    │       │   ├── feedparser.parse(content)
    │       │   ├── normalize_url(parsed.feed.link)
    │       │   ├── _to_datetime(entry.published_parsed / updated_parsed)
    │       │   └── build FeedParseResult(items=[FeedItem...])
    │       ├── _choose_feed_source_url(endpoint_url, parsed)
    │       ├── _ensure_source(conn, source_url, name)
    │       │   ├── domain_from_url(url)
    │       │   ├── base_url_from_url(url)
    │       │   └── upsert_source(...)
    │       ├── upsert_endpoint(... source_id=source.id)
    │       └── for each parsed feed item:
    │           ├── _is_same_source_domain(item.url, source_domain)
    │           ├── get_article_by_url(conn, item.url)
    │           ├── _merge_json_list(existing.discovered_via_json, "feed")
    │           │   ├── json_load_list(...)
    │           │   └── json_dump(...)
    │           ├── _merge_json_list(existing.discovery_sources_json, endpoint.url)
    │           └── upsert_article(...)
    │       ├── mark_endpoint_success(...) OR mark_endpoint_error(...)
    │       └── time.sleep(SLEEP_SECONDS)
    │
    ├── discover_sitemaps_for_sources(conn, http_client)
    │   ├── list_sources(conn)
    │   └── for each source:
    │       ├── discover_sitemap_endpoints(http_client, source.base_url)
    │       │   ├── GET {base_url}/robots.txt
    │       │   ├── parse "Sitemap:" lines
    │       │   ├── normalize_url(...)
    │       │   └── fallback to {base_url}/sitemap.xml
    │       ├── upsert_endpoint(endpoint_type="sitemap", url=sitemap_url)
    │       └── time.sleep(SLEEP_SECONDS)
    │
    ├── ingest_sitemaps(conn, http_client)
    │   ├── list_endpoints(conn, "sitemap")
    │   └── for each sitemap endpoint:
    │       ├── iter_sitemap_urls(http_client, sitemap_url, ...)
    │       │   ├── pending = [sitemap_url]
    │       │   ├── while pending and results < max_urls:
    │       │   │   ├── http_client.get_bytes(current)
    │       │   │   ├── _decode_sitemap_bytes(...)
    │       │   │   ├── parse XML
    │       │   │   ├── if sitemapindex:
    │       │   │   │   └── collect nested sitemap URLs
    │       │   │   ├── elif urlset:
    │       │   │   │   └── collect SitemapItem(url, lastmod_at)
    │       │   │   ├── elif plaintext .txt sitemap:
    │       │   │   │   └── _extract_plaintext_url_items(...)
    │       │   │   └── fallback:
    │       │   │       └── _extract_plaintext_sitemap_urls(...)
    │       │   └── return list[SitemapItem]
    │       └── for each sitemap item:
    │           ├── is_probably_content_url(item.url)
    │           ├── if endpoint.source_id is None:
    │           │   ├── _ensure_source(conn, item.url)
    │           │   └── upsert_endpoint(... source_id=...)
    │           ├── get_article_by_url(conn, item.url)
    │           ├── _merge_json_list(..., "sitemap")
    │           ├── _merge_json_list(..., endpoint.url)
    │           └── upsert_article(...)
    │       ├── mark_endpoint_success(...) OR mark_endpoint_error(...)
    │       └── time.sleep(SLEEP_SECONDS)
    │
    ├── enrich_pending_articles(conn, http_client)
    │   ├── get_pending_articles(conn, ENRICH_LIMIT_PER_RUN)
    │   └── for each article:
    │       ├── http_client.get_text(article.url)
    │       ├── extract_article(html, article.url)
    │       │   ├── trafilatura.extract_metadata(...)
    │       │   ├── trafilatura.extract(...)
    │       │   ├── _parse_metadata_date(...)
    │       │   └── normalize_url(canonical_url)
    │       ├── if len(text) < MIN_ARTICLE_LENGTH:
    │       │   └── raise error
    │       ├── extract_indicators(text)
    │       │   ├── CVE regex
    │       │   ├── IP regex
    │       │   ├── email regex
    │       │   └── hash regex
    │       ├── sha256_text(text)
    │       ├── mark_article_enriched(...)
    │       └── OR mark_article_error(...)
    │       └── time.sleep(SLEEP_SECONDS)
    │
    ├── get_counts(conn)
    └── conn.close()
```