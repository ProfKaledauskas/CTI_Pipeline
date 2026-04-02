# Intel Pipeline

`intel_pipeline` is a cyber content ingestion pipeline that collects
articles from configured sources, enriches them, extracts basic indicators, and
stores the results in PostgreSQL.

At the current stage, the pipeline supports:

- RSS/Atom feed ingestion
- sitemap discovery through `robots.txt` and `/sitemap.xml`
- article URL normalization and deduplication
- article page fetching
- main-text extraction with `trafilatura`
- regex-based indicator extraction
- PostgreSQL persistence
- error and processing status tracking

Current priority:
- reliably get source data into the database

Not yet in scope:
- OpenCTI integration
- relevance scoring/classification
- source-specific parsing rules
- scheduling
- async workers
- advanced entity extraction

---

## Table of Contents

- [Project Goal](#project-goal)
- [Current Capabilities](#current-capabilities)
- [High-Level Flow](#high-level-flow)
- [Project Structure](#project-structure)
- [Setup](#setup)
- [How to Run](#how-to-run)
- [Database Overview](#database-overview)
- [Module Documentation](#module-documentation)
  - [config.py](#configpy)
  - [utils.py](#utilspy)
  - [db.py](#dbpy)
  - [feeds.py](#feedspy)
  - [sitemaps.py](#sitemapspy)
  - [articles.py](#articlespy)
  - [indicators.py](#indicatorspy)
  - [pipeline.py](#pipelinepy)
  - [main.py](#mainpy)
- [Runtime Behavior](#runtime-behavior)
- [Useful SQL Queries](#useful-sql-queries)
- [Known Limitations](#known-limitations)
- [Next Steps](#next-steps)

---

## Project Goal

The goal of this project is to automate the collection of cyber-related content
from multiple news and security sources.

Instead of manually checking dozens of websites, the pipeline:

1. discovers article URLs from known sources
2. fetches full article pages
3. extracts readable article text
4. extracts basic indicators using regex
5. stores all results in PostgreSQL

This provides a clean foundation for future integrations such as OpenCTI.

---

## Current Capabilities

The current implementation can:

- read feed URLs from `Resources/rss_urls.txt`
- register and track feed endpoints
- discover sitemap endpoints per source
- parse feeds and sitemaps for article URLs
- normalize and deduplicate URLs
- store discovered articles in PostgreSQL
- fetch and enrich pending articles
- extract:
  - title
  - canonical URL
  - publication date
  - main article text
- extract basic indicators:
  - CVEs
  - IPv4 addresses
  - email addresses
  - hashes
- track:
  - discovered items
  - enriched items
  - errors

---

## High-Level Flow

```bash
START
  |
  v
Load configuration
  - env vars
  - feed file path
  - DB DSN
  - runtime limits/timeouts
  |
  v
Configure logging
  |
  v
Open PostgreSQL connection
  |
  v
Initialize database schema
  - sources
  - discovery_endpoints
  - articles
  |
  v
Create HTTP client
  |
  v
Read feed URLs from feed file
  |
  v
Register feed endpoints in DB
  - type = feed
  - deduplicated by (endpoint_type, url)
  |
  v
For each feed endpoint
  |
  +--> Fetch feed content
  |      |
  |      +--> Parse feed metadata
  |      |      - site_url
  |      |      - site_title
  |      |      - feed items
  |      |
  |      +--> Ensure source exists
  |      |      - domain
  |      |      - base_url
  |      |      - source name
  |      |
  |      +--> For each feed item
  |      |      |
  |      |      +--> Normalize article URL
  |      |      +--> Ensure source exists for article
  |      |      +--> Check if article already exists
  |      |      +--> Merge discovery metadata
  |      |      |      - discovered_via_json += "feed"
  |      |      |      - discovery_sources_json += feed URL
  |      |      +--> Upsert article
  |      |
  |      +--> Mark feed endpoint success
  |
  +--> On failure
         - mark endpoint error
  |
  v
List known sources from DB
  |
  v
For each source
  |
  +--> Discover sitemap endpoints
  |      - check robots.txt
  |      - fallback to /sitemap.xml
  |      - normalize URLs
  |      - deduplicate
  |
  +--> Register sitemap endpoints in DB
  |      - type = sitemap
  |
  +--> On failure
         - log error
  |
  v
For each sitemap endpoint
  |
  +--> Fetch sitemap
  |      |
  |      +--> Decode XML or gzip
  |      +--> Parse sitemapindex or urlset
  |      +--> Recursively walk nested sitemaps
  |      +--> Collect URLs up to configured max
  |
  +--> For each sitemap item
  |      |
  |      +--> Normalize URL
  |      +--> Filter non-content URLs
  |      |      - skip images, PDFs, XML, feeds, tags, authors, etc.
  |      |
  |      +--> Ensure source exists if missing
  |      +--> Check if article already exists
  |      +--> Merge discovery metadata
  |      |      - discovered_via_json += "sitemap"
  |      |      - discovery_sources_json += sitemap URL
  |      +--> Upsert article
  |
  +--> Mark sitemap endpoint success
  |
  +--> On failure
         - mark endpoint error
  |
  v
Select pending articles for enrichment
  - article_text IS NULL
  - status in ('discovered', 'error')
  - limited per run
  |
  v
For each pending article
  |
  +--> Fetch article HTML
  |      |
  |      +--> Extract metadata with trafilatura
  |      |      - title
  |      |      - canonical URL
  |      |      - published date
  |      |
  |      +--> Extract main article text
  |      |
  |      +--> Validate minimum text length
  |      |
  |      +--> Extract indicators from text
  |      |      - CVEs
  |      |      - IPv4s
  |      |      - emails
  |      |      - hashes
  |      |
  |      +--> Hash article text (SHA-256)
  |      |
  |      +--> Update article as enriched
  |             - canonical_url
  |             - title
  |             - published_at
  |             - article_text
  |             - content_hash
  |             - indicators_json
  |             - status = enriched
  |
  +--> On failure
         - mark article error
         - status = error
  |
  v
Get final counts
  - total_articles
  - enriched_articles
  - error_articles
  - discovered_articles
  |
  v
Log run summary
  |
  v
Close DB connection
  |
  v
END
```
## State flow of a single Article

```bash
URL discovered
   |
   v
Stored in articles table
status = discovered
   |
   v
Selected for enrichment
   |
   +--> success
   |      |
   |      v
   |   text extracted
   |   indicators extracted
   |   status = enriched
   |
   +--> failure
          |
          v
       error stored
       status = error
       eligible for retry later
```

---

## Project Structure

```text
intel_pipeline/
├── docker-compose.yml
├── requirements.txt
├── .env (or config.py)
├── Resources/
│   └── rss_urls.txt
└── intel_pipeline/
    ├── __init__.py
    ├── main.py
    ├── config.py
    ├── db.py
    ├── utils.py
    ├── feeds.py
    ├── sitemaps.py
    ├── articles.py
    ├── indicators.py
    └── pipeline.py
```
## Setup

### Prerequisites

Make sure you have:

- Python 3.11+ recommended
- PostgreSQL 14+ recommended
- network access to the configured feed and article sources

### 1. Create a virtual environment

```bash
python -m venv .venv
```
Activate it:

```bash
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Create the PostgreSQL database


Just download and intall postgreSQL. The script should take care of the creation of the data base and all of the tables.

Just in case:

```sql
CREATE DATABASE intel_pipeline;
CREATE USER intel WITH PASSWORD 'intel';
GRANT ALL PRIVILEGES ON DATABASE intel_pipeline TO intel;
```

The application creates its tables automatically on first run through
`init_db() -> db.py`

### 4. Configure feed sources

By default, the code reads feed URLs from:

```text
Resources/test_sources.txt 
```

This is controlled by:

```text
INTEL_FEED_FILE -> config.py / .env
```

Example feed file:

```text
https://example.com/rss
https://another-source.com/feed
```

One URL per line. Empty lines and lines starting with `#` are ignored.

### 5. Set environment variables

You can export variables manually or use a `.env` loader of your choice. Or do it dynamicaly. See `config.py`

| Variable                              | Default                           | Purpose                                   |
| ------------------------------------- | --------------------------------- | ----------------------------------------- |
| `INTEL_FEED_FILE`                     | `Resources/test_sources.txt`      | Text file containing feed URLs            |
| `INTEL_DB_HOST`                       | `127.0.0.1`                       | PostgreSQL host                           |
| `INTEL_DB_PORT`                       | `5432`                            | PostgreSQL port                           |
| `INTEL_DB_NAME`                       | `intel_pipeline`                  | Database name                             |
| `INTEL_DB_USER`                       | `intel`                           | Database user                             |
| `INTEL_DB_PASSWORD`                   | `intel`                           | Database password                         |
| `INTEL_DATABASE_DSN`                  | built from DB variables           | Full psycopg DSN                          |
| `INTEL_REQUEST_TIMEOUT`               | `20`                              | HTTP timeout in seconds                   |
| `INTEL_IMPERSONATE`                   | `chrome`                          | Browser impersonation for `curl_cffi`     |
| `INTEL_SLEEP_SECONDS`                 | `1.0`                             | Delay between requests                    |
| `INTEL_MAX_SITEMAP_URLS_PER_SOURCE`   | `500`                             | Max URLs collected from sitemap processing |
| `INTEL_ENRICH_LIMIT_PER_RUN`          | `300`                             | Max pending articles enriched per run     |
| `INTEL_MIN_ARTICLE_LENGTH`            | `200`                             | Minimum extracted text length             |
| `INTEL_LOG_LEVEL`                     | `INFO`                            | Logging level                             |

---

## How to Run

### Run the pipeline

From the project root:

```bash
python -m intel_pipeline.main
```

Or:

```bash
python intel_pipeline/main.py
```

Using module execution is preferred.

### What happens during a run

Each run performs the following steps:

1. initialize the database schema if needed
2. register feed endpoints from the configured feed file
3. fetch and parse all feed endpoints
4. create/update source records
5. discover sitemap endpoints from known sources
6. fetch and parse sitemap URLs
7. store discovered article URLs
8. select pending articles for enrichment
9. fetch article pages
10. extract article text and metadata with `trafilatura`
11. extract indicators with regex
12. update the database

### Example Run
The application logs progress for:

- feed registration
- feed fetch success/failure
- sitemap discovery
- sitemap fetch success/failure
- article enrichment success/failure
- final article counts

#### Example:

```text
2026-04-02 06:00:00,000 | INFO | intel_pipeline.pipeline | Registered 10 feed endpoints
2026-04-02 06:00:02,000 | INFO | intel_pipeline.pipeline | Feed done: https://example.com/rss | parsed=25 | saved=25
2026-04-02 06:00:05,000 | INFO | intel_pipeline.pipeline | Sitemap done: https://example.com/sitemap.xml | parsed=120 | saved=84
2026-04-02 06:00:20,000 | INFO | intel_pipeline.pipeline | Enriched article id=42
2026-04-02 06:00:21,000 | INFO | intel_pipeline.pipeline | Run complete: {'total_articles': 300, 'enriched_articles': 180, 'error_articles': 20, 'discovered_articles': 100}
```

### Running repeatedly

The pipeline is safe to run multiple times.

Why:

- feeds are upserted by `(endpoint_type, url)`
- sources are upserted by `domain`
- articles are deduplicated by `url`
- already enriched articles are not selected again unless their stored content is still missing

This makes the current implementation suitable for cron or another external scheduler later.

---

## Database Overview

The pipeline uses three main tables:

- `sources`
- `discovery_endpoints`
- `articles`

The schema is created automatically by `init_db()` in `db.py`.

### 1. `sources`

Represents a website or publisher.

Purpose:

- track known domains
- associate articles and endpoints with their origin
- store a friendly source name and base URL

Key columns:

- `id` — primary key
- `name` — display name of the source
- `domain` — unique domain name
- `base_url` — root site URL such as `https://example.com`
- `created_at`, `updated_at` — timestamps

Example:

| id  | name             | domain      | base_url              |
| --- | ---------------- | ----------- | --------------------- |
| 1   | Example Security | example.com | https://example.com   |

### 2. `discovery_endpoints`

Stores the URLs used to discover content.

Supported endpoint types:

- `feed`
- `sitemap`

Purpose:

- track which feeds and sitemaps are known
- track success/failure state
- associate an endpoint with a source when possible

Key columns:

- `id` — primary key
- `source_id` — optional foreign key to `sources`
- `endpoint_type` — either `feed` or `sitemap`
- `url` — endpoint URL
- `last_checked_at` — last time the endpoint was processed
- `last_success_at` — last successful processing time
- `last_error` — last error message
- `created_at`, `updated_at` — timestamps

Uniqueness:

- unique on `(endpoint_type, url)`

Example:

| id  | source_id | endpoint_type | url                             |
| --- | --------- | ------------- | ------------------------------- |
| 10  | 1         | feed          | https://example.com/rss         |
| 11  | 1         | sitemap       | https://example.com/sitemap.xml |

### 3. `articles`

Stores discovered and enriched article records.

Purpose:

- track discovered URLs
- store article metadata and extracted content
- record indicator extraction results
- track processing state and errors

Key columns:

- `id` — primary key
- `source_id` — foreign key to `sources`
- `url` — unique discovered URL
- `canonical_url` — canonical URL extracted from article metadata
- `title` — article title
- `summary` — summary from feed if available
- `published_at` — publication timestamp
- `source_lastmod_at` — last modification time from sitemap if available
- `article_text` — extracted article body
- `content_hash` — SHA-256 of extracted text
- `indicators_json` — extracted indicators as JSON string
- `discovered_via_json` — JSON list such as `["feed"]` or `["feed", "sitemap"]`
- `discovery_sources_json` — JSON list of specific endpoint URLs that found the article
- `status` — one of:
  - `discovered`
  - `enriched`
  - `error`
- `error` — last article processing error
- `first_seen_at` — first discovery time
- `last_seen_at` — most recent rediscovery time
- `fetched_at` — last fetch/enrichment attempt

### Article lifecycle

An article usually moves through these states:

1. `discovered`
   - URL found in a feed or sitemap
   - metadata may be partial
   - `article_text` is still null

2. `enriched`
   - article page fetched successfully
   - text extracted
   - indicators extracted
   - `content_hash` populated

3. `error`
   - fetch or extraction failed
   - error message stored in `error`
   - article may be retried in later runs

### Relationships

```text
sources (1) ----< discovery_endpoints
sources (1) ----< articles
```

A source can have many feeds, many sitemaps, and many articles.

### Stored indicator format

`indicators_json` is stored as a JSON string with this shape:

```json
{
  "cves": ["CVE-2024-12345"],
  "ips": ["192.0.2.1"],
  "emails": ["analyst@example.com"],
  "hashes": ["44d88612fea8a8f36de82e1278abb02f"]
}
```

### Indexes

The current schema includes indexes on:

- `discovery_endpoints(source_id)`
- `articles(source_id)`
- `articles(status)`
- `articles(published_at)`

These support common filtering and lookup operations during ingestion and
enrichment.

### Persistence behavior

- URLs are deduplicated at the database level using `UNIQUE`
- source updates preserve existing values when new values are empty
- endpoint updates preserve existing `source_id` unless a new one is supplied
- article updates preserve previously stored metadata when the new value is null
- discovery methods and discovery source URLs are merged into JSON list fields