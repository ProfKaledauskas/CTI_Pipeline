# Intel Pipeline

`intel_pipeline` is a cyber threat intelligence content ingestion pipeline. It collects
articles from configured RSS/Atom feeds and XML sitemaps, enriches them with full
article text and extracted indicators, and stores everything in PostgreSQL.

---

## Table of Contents

- [Capabilities](#capabilities)
- [Project Structure](#project-structure)
- [Setup](#setup)
- [How to Run](#how-to-run)
- [Web UI](#web-ui)
- [Configuration](#configuration)
- [Database Overview](#database-overview)
- [Module Reference](#module-reference)
- [Useful SQL Queries](#useful-sql-queries)

---

## Capabilities

- Read-only web UI with article feed, keyword search, and detail view
- RSS/Atom feed ingestion
- Sitemap discovery via `robots.txt` and `/sitemap.xml`
- URL normalization and deduplication (tracking params stripped)
- Content-hash deduplication — duplicate articles across different URLs are linked, not duplicated
- Per-source relevance filtering (path-based and sitemap keyword rules)
- Article page fetching with browser impersonation and retry logic
- Main-text extraction with `trafilatura`
- Regex-based indicator extraction: CVEs, IPv4s, emails, hashes
- Domain-level rate limiting
- JSON-structured logging
- Per-run metrics stored in `pipeline_runs` table

Not in scope:
- OpenCTI integration
- Async workers
- ML-based relevance scoring

---

## Project Structure

```
Threat_Intelligence_Pipeline/
├── docker-compose.yaml
├── requirements.txt
├── Resources/
│   └── working_sources.txt       # one feed URL per line
├── Documentation/
│   ├── README.md
│   └── Flow.md
├── web/                          # frontend static assets
│   ├── index.html
│   ├── style.css
│   └── logic.js
└── src/intel_pipeline/
    ├── main.py
    ├── config.py
    ├── db.py
    ├── utils.py
    ├── feeds.py
    ├── sitemaps.py
    ├── articles.py
    ├── indicators.py
    ├── relevance.py
    ├── rate_limit.py
    ├── pipeline.py
    └── web.py                    # FastAPI web server
```

---

## Setup

### Prerequisites

- Python 3.11+
- PostgreSQL 14+
- Network access to configured sources

### 1. Virtual environment

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Database

Start PostgreSQL via Docker:

```bash
docker-compose up -d
```

Or manually:

```sql
CREATE DATABASE intel_pipeline;
CREATE USER intel WITH PASSWORD 'intel';
GRANT ALL PRIVILEGES ON DATABASE intel_pipeline TO intel;
```

Schema is created automatically on first run by `init_db()`.

### 4. Feed sources

Add feed URLs to `Resources/working_sources.txt` — one per line.
Lines starting with `#` and blank lines are ignored.

---

## How to Run

```bash
python -m intel_pipeline.main
```

Each run is safe to repeat — all inserts are upserts, already-enriched articles are skipped.
Designed for cron or an external scheduler.

---

## Web UI

Read-only browser interface served by FastAPI. Runs independently of the pipeline.

### Start the server

```bash
uvicorn intel_pipeline.web:app --reload
```

Open `http://localhost:8000`.

### Features

- **Article feed** — latest enriched articles, paginated, sortable by status
- **Keyword search** — searches title, summary, and full article text
- **Status filter** — view enriched / discovered / error / filtered articles
- **Detail panel** — full metadata, extracted indicators table, article body text
- **Stats bar** — live counts per status across entire database

### API endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Serves the UI |
| `GET` | `/api/articles` | Paginated article list. Params: `q`, `status`, `page`, `page_size` |
| `GET` | `/api/articles/{id}` | Full article detail. Resolves text from canonical primary if duplicate |
| `GET` | `/api/stats` | Per-status article counts |

Static assets (`web/`) are served under `/static/`.

### What one run does

1. Initialize schema
2. Register feed endpoints from feed file
3. Fetch due feeds → discover article URLs
4. Discover sitemaps per source (via `robots.txt`)
5. Fetch due sitemaps → discover more article URLs
6. Enrich pending articles: fetch HTML, extract text + indicators
7. Deduplicate by content hash — link duplicates to primary
8. Store run metrics in `pipeline_runs`

---

## Configuration

All settings via environment variables. Defaults work for local dev.

| Variable | Default | Purpose |
|----------|---------|---------|
| `INTEL_FEED_FILE` | `Resources/working_sources.txt` | Feed URL list |
| `INTEL_WEB_HOST` | `127.0.0.1` | Web server bind host (uvicorn) |
| `INTEL_WEB_PORT` | `8000` | Web server bind port (uvicorn) |
| `INTEL_DB_HOST` | `127.0.0.1` | PostgreSQL host |
| `INTEL_DB_PORT` | `5432` | PostgreSQL port |
| `INTEL_DB_NAME` | `intel_pipeline` | Database name |
| `INTEL_DB_USER` | `intel` | DB user |
| `INTEL_DB_PASSWORD` | `intel` | DB password |
| `INTEL_DATABASE_DSN` | built from above | Full psycopg DSN (overrides individual vars) |
| `INTEL_REQUEST_TIMEOUT` | `20` | HTTP timeout (seconds) |
| `INTEL_IMPERSONATE` | `chrome` | Browser impersonation profile |
| `MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN` | `1.0` | Rate limit delay per domain |
| `INTEL_MAX_SITEMAP_URLS_PER_SOURCE` | `500` | Max URLs collected per sitemap tree |
| `INTEL_MAX_PLAINTEXT_URLS_PER_SITEMAP` | `300` | Max URLs from plaintext sitemaps |
| `INTEL_ENRICH_LIMIT_PER_RUN` | `500` | Max articles enriched per run |
| `INTEL_MIN_ARTICLE_LENGTH` | `200` | Min extracted text length (chars) |
| `INTEL_LOG_LEVEL` | `INFO` | Log level |

Fetch intervals (hardcoded):

| Stage | Interval |
|-------|----------|
| Feed re-fetch | 30 min |
| Sitemap re-fetch | 6 hours |
| Sitemap discovery | 24 hours |

---

## Database Overview

Four tables, created automatically.

### `sources`
Known domains/publishers.

Key columns: `id`, `domain` (unique), `base_url`, `name`, `last_sitemap_discovery_at`

### `discovery_endpoints`
Feed and sitemap URLs with fetch history.

Key columns: `id`, `source_id`, `endpoint_type` (feed|sitemap), `url`, `last_checked_at`, `last_success_at`, `last_error`

Unique on: `(endpoint_type, url)`

### `articles`
Discovered and enriched article records.

| Column | Description |
|--------|-------------|
| `url` | Unique discovered URL |
| `canonical_url` | Canonical URL from article metadata |
| `status` | `discovered` / `enriched` / `error` / `filtered` |
| `article_text` | Extracted body text (NULL until enriched) |
| `content_hash` | SHA-256 of article text |
| `canonical_id` | FK to primary article if this is a duplicate |
| `indicators_json` | `{"cves":[], "ips":[], "emails":[], "hashes":[]}` |
| `discovered_via_json` | `["feed"]` / `["sitemap"]` / `["feed","sitemap"]` |
| `discovery_sources_json` | Endpoint URLs that found this article |
| `error` | Last error message |

Article lifecycle:
```
discovered → enriched                   success
discovered → error                      fetch/extraction failure, retried next run
discovered → error  FILTERED:...        relevance rule matched, not retried
enriched   + canonical_id set           duplicate — points to primary, text stored once
```

Permanent errors (not retried): `HTTP 404`, `HTTP 410`, `FILTERED:*`

Indexes: `status`, `published_at`, `content_hash`, `canonical_id`, compound `(status, published_at DESC)`

### `pipeline_runs`
One row per execution.

Key columns: `started_at`, `finished_at`, `duration_seconds`, `feeds_fetched`, `feeds_failed`, `sitemaps_fetched`, `sitemaps_failed`, `articles_discovered`, `articles_enriched`, `articles_duplicated`, `articles_failed`, `articles_filtered`

---

## Module Reference

### `config.py`
All runtime constants from environment variables.

### `utils.py`
- `configure_logging` — JSON formatter to stdout
- `normalize_url` — strips tracking params, lowercases, removes trailing slash
- `is_probably_content_url` — filters non-article URLs (images, PDFs, tag pages, etc.)
- `HttpClient` — `curl_cffi` session with rate limiting and retry (exponential backoff on 5xx/network errors; hard fail on 404/410)
- `domain_from_url`, `base_url_from_url`, `sha256_text`, `json_dump`, `json_load_list`

### `rate_limit.py`
`DomainRateLimiter` — enforces minimum delay between requests per domain.

### `db.py`
All PostgreSQL operations: schema init, upserts, state transitions, `find_duplicate_primary`, `insert_pipeline_run`.

### `feeds.py`
Parses RSS/Atom bytes into `FeedParseResult` / `FeedItem` via `feedparser`.

### `sitemaps.py`
- `discover_sitemap_endpoints` — reads `robots.txt`, falls back to `/sitemap.xml`
- `iter_sitemap_urls` — walks sitemapindex/urlset trees recursively, handles gzip

### `articles.py`
Extracts article text and metadata from HTML via `trafilatura`. Returns `ArticleExtractionResult`.

### `indicators.py`
Regex extraction of CVEs, IPv4s, emails, hashes (MD5/SHA-1/SHA-256).

### `relevance.py`
Per-source `SourceRule` dataclass controlling:
- `allowed/blocked_sitemap_keywords`
- `allowed/blocked_article_path_prefixes`
- `required/blocked_text_keywords`

Sources without a rule pass through unfiltered. Current rules: `microsoft.com`, `theguardian.com`, `gizmodo.com`.

### `pipeline.py`
Orchestrates all stages, tracks run metrics. See `Flow.md` for full call tree.

### `web.py`
FastAPI application. Exposes read-only REST API over the PostgreSQL database and serves the `web/` static frontend. No pipeline logic — safe to run concurrently with the pipeline.

### `main.py`
Entrypoint — calls `configure_logging` then `run_pipeline`.

---

## Useful SQL Queries

```sql
-- Run history
SELECT started_at, duration_seconds, articles_enriched, articles_failed
FROM pipeline_runs ORDER BY started_at DESC LIMIT 10;

-- Pending articles
SELECT count(*) FROM articles WHERE status = 'discovered';

-- Duplicate groups
SELECT canonical_id, count(*) AS dupe_count
FROM articles WHERE canonical_id IS NOT NULL
GROUP BY canonical_id ORDER BY dupe_count DESC;

-- All URLs for a duplicate group
SELECT url, first_seen_at, discovery_sources_json
FROM articles WHERE canonical_id = <primary_id>
UNION
SELECT url, first_seen_at, discovery_sources_json
FROM articles WHERE id = <primary_id>;

-- Recent errors
SELECT url, error, fetched_at FROM articles
WHERE status = 'error' ORDER BY fetched_at DESC LIMIT 20;

-- Articles with CVEs
SELECT url, indicators_json FROM articles
WHERE indicators_json LIKE '%CVE%' AND status = 'enriched'
ORDER BY published_at DESC;
```
