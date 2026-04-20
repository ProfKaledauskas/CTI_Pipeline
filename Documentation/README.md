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
- RSS/Atom feed ingestion from manually configured feed URLs
- Sitemap-only ingestion for sites without feeds (no feed URL required)
- Sitemap discovery via `robots.txt` and `/sitemap.xml`
- robots.txt `Disallow` enforcement — blocked article URLs are skipped or filtered, not fetched
- URL normalization and deduplication (tracking params stripped)
- Content-hash deduplication — duplicate articles across different URLs are linked, not duplicated
- Per-source relevance filtering (path-based and sitemap keyword rules)
- Article page fetching with browser impersonation and retry logic
- Main-text extraction with `trafilatura`
- Regex-based indicator extraction: CVEs, IPv4s, emails, hashes
- Domain-level rate limiting
- JSON-structured logging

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
│   ├── working_sources.txt       # one feed/atom URL per line
│   └── urls_without_rss.txt      # one site base URL per line (no feed required)
├── Documentation/
│   ├── README.md
│   └── Flow.md
├── frontend/                     # static assets served by FastAPI
│   ├── index.html
│   ├── style.css
│   └── logic.js
└── src/intel_pipeline/
    ├── main.py                   # entrypoint
    ├── config.py                 # env var constants
    ├── utils.py                  # shared helpers (URL, hashing, logging)
    ├── analysis/
    │   ├── indicators.py         # CVE/IP/hash/email regex extraction
    │   └── relevance.py          # per-source filter rules
    ├── core/
    │   ├── pipeline.py           # orchestration
    │   ├── feeds.py              # RSS/Atom parsing
    │   ├── sitemaps.py           # sitemap discovery + crawling
    │   └── articles.py           # trafilatura text extraction
    ├── db/
    │   └── queries.py            # all PostgreSQL operations
    ├── http/
    │   ├── client.py             # HttpClient (curl-cffi + retry)
    │   ├── rate_limit.py         # DomainRateLimiter
    │   └── robots.py             # RobotsCache (protego-based, per-domain)
    └── web/
        └── server.py             # FastAPI app + REST API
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

### 4. Sources

**Sites with feeds** — add feed/atom URLs to `Resources/working_sources.txt`, one per line.

**Sites without feeds** — add site base URLs to `Resources/urls_without_rss.txt`, one per line.
The pipeline will discover sitemaps for these automatically via `robots.txt`.

Lines starting with `#` and blank lines are ignored in both files.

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

Static assets (`frontend/`) are served under `/static/`.

### What one run does

1. Initialize schema
2. Register feed endpoints from `working_sources.txt`
3. Register sitemap-only sources from `urls_without_rss.txt`
4. Fetch due feeds → discover article URLs
5. Discover sitemaps for all sources (via `robots.txt` + `/sitemap.xml` fallback)
6. Fetch due sitemaps → discover more article URLs (robots.txt Disallow applied per URL)
7. Enrich pending articles: robots.txt check → fetch HTML → extract text + indicators
8. Deduplicate by content hash — link duplicates to primary

---

## Configuration

All settings via environment variables. Defaults work for local dev.

| Variable | Default | Purpose |
|----------|---------|---------|
| `INTEL_FEED_FILE` | `Resources/working_sources.txt` | Feed URL list |
| `INTEL_SITEMAP_SOURCE_FILE` | `Resources/urls_without_rss.txt` | Sitemap-only site list |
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

Three tables, created automatically.

### `sources`
Known domains/publishers. Created from both feed ingestion and `urls_without_rss.txt` registration.

Key columns: `id`, `domain` (unique), `base_url`, `name`, `last_sitemap_discovery_at`

### `discovery_endpoints`
Feed and sitemap URLs with fetch history.

Key columns: `id`, `source_id`, `endpoint_type` (`feed` | `sitemap`), `url`, `last_checked_at`, `last_success_at`, `last_error`

Unique on: `(endpoint_type, url)`

Note: sites from `urls_without_rss.txt` have no endpoint row until sitemap discovery runs and finds their sitemap URLs.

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
| `error` | Last error message or filter reason |

Article lifecycle:
```
discovered → enriched                        success
discovered → error                           fetch/extraction failure, retried next run
discovered → filtered  (blocked article path, robots.txt disallow, ...)   not retried
enriched   + canonical_id set                duplicate — points to primary, text stored once
```

Permanent errors (not retried): `HTTP 404`, `HTTP 410`, `filtered`

Indexes: `status`, `published_at`, `content_hash`, `canonical_id`, compound `(status, published_at DESC)`

---

## Module Reference

### `config.py`
All runtime constants from environment variables. Includes `FEED_FILE` and `SITEMAP_SOURCE_FILE`.

### `utils.py`
- `configure_logging` — JSON formatter to stdout
- `normalize_url` — strips tracking params, lowercases, removes trailing slash
- `is_probably_content_url` — filters non-article URLs (images, PDFs, tag pages, etc.)
- `domain_from_url`, `base_url_from_url`, `sha256_text`, `json_dump`, `json_load_list`

### `http/client.py`
`HttpClient` — `curl_cffi` session with rate limiting and retry (exponential backoff on 5xx/network errors; hard fail on 404/410).

### `http/rate_limit.py`
`DomainRateLimiter` — enforces minimum delay between requests per domain.

### `http/robots.py`
`RobotsCache` — fetches and parses `robots.txt` once per domain per pipeline run using `protego`.
Supports wildcards (`*`) and end anchors (`$`) in Disallow rules. Defaults to allow-all if robots.txt is unreachable.

`is_allowed(url)` — returns `False` if the URL matches a `Disallow` rule for `User-agent: *`.

robots.txt is **not** checked for:
- Feed endpoint URLs (manually configured subscriptions)
- Sitemap endpoint URLs (discovered from robots.txt itself)

robots.txt **is** checked for:
- Article URLs discovered from sitemaps (before upsert)
- Article URLs during enrichment (before HTTP fetch)

### `db/queries.py`
All PostgreSQL operations: schema init, upserts, state transitions, `find_duplicate_primary`.

### `core/feeds.py`
Parses RSS/Atom bytes into `FeedParseResult` / `FeedItem` via `feedparser`.

### `core/sitemaps.py`
- `discover_sitemap_endpoints` — reads `robots.txt` for `Sitemap:` lines, falls back to `/sitemap.xml`
- `iter_sitemap_urls` — walks sitemapindex/urlset trees recursively, handles gzip and plaintext sitemaps

### `core/articles.py`
Extracts article text and metadata from HTML via `trafilatura`. Returns `ArticleExtractionResult`.

### `analysis/indicators.py`
Regex extraction of CVEs, IPv4s, emails, hashes (MD5/SHA-1/SHA-256).

### `analysis/relevance.py`
Per-source `SourceRule` dataclass controlling:
- `allowed/blocked_sitemap_keywords`
- `allowed/blocked_article_path_prefixes`
- `required/blocked_text_keywords`

Sources without a rule pass through unfiltered. Current rules: `microsoft.com`, `theguardian.com`, `thecyberwire.com`, `gizmodo.com`, `bleepingcomputer.com`, `paloaltonetworks.com`, `strikeready.com`.

### `core/pipeline.py`
Orchestrates all stages. See `Flow.md` for the full call tree.

### `web/server.py`
FastAPI application. Exposes read-only REST API over the PostgreSQL database and serves the `frontend/` static assets. No pipeline logic — safe to run concurrently with the pipeline.

### `main.py`
Entrypoint — calls `configure_logging` then `run_pipeline`.

---

## Useful SQL Queries

```sql
-- Pending articles
SELECT count(*) FROM articles WHERE status = 'discovered';

-- Filtered articles and their reasons
SELECT url, error FROM articles WHERE status = 'filtered' ORDER BY first_seen_at DESC LIMIT 20;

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

-- Delete all data for a domain
DELETE FROM articles
WHERE source_id = (SELECT id FROM sources WHERE domain = 'example.com');
DELETE FROM discovery_endpoints
WHERE source_id = (SELECT id FROM sources WHERE domain = 'example.com');
DELETE FROM sources WHERE domain = 'example.com';
```
