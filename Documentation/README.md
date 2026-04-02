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

### Persistence Behavior

- URLs are deduplicated at the database level using `UNIQUE`
- source updates preserve existing values when new values are empty
- endpoint updates preserve existing `source_id` unless a new one is supplied
- article updates preserve previously stored metadata when the new value is null
- discovery methods and discovery source URLs are merged into JSON list fields

## Module Documentation

- `config.py` — runtime configuration
- `utils.py` — shared helpers, URL handling, HTTP client, JSON helpers, logging
- `db.py` — PostgreSQL schema and persistence operations
- `feeds.py` — RSS/Atom parsing
- `sitemaps.py` — sitemap discovery and XML parsing
- `articles.py` — article content and metadata extraction
- `indicators.py` — regex-based indicator extraction
- `pipeline.py` — orchestration of the full ingestion and enrichment process
- `main.py` — application entrypoint

---

### `config.py`

#### Responsibility

`config.py` centralizes runtime configuration. It reads values from environment
variables and exposes them as module-level constants used by the rest of the
pipeline.

This module is the source for:

- file locations
- database connection settings
- HTTP behavior
- processing limits
- runtime throttling
- logging level

#### Key settings
##### Processing limits

- `MAX_SITEMAP_URLS_PER_SOURCE` — limit for sitemap URL collection
- `ENRICH_LIMIT_PER_RUN` — max number of articles to enrich in one run
- `MIN_ARTICLE_LENGTH` — minimum extracted article text length

These act as safety and control boundaries during ingestion and enrichment.

### `utils.py`

#### Responsibility

`utils.py` contains cross-cutting helpers used across the project. It includes:

- logging setup
- file reading
- URL normalization and filtering
- domain/base URL extraction
- hashing
- JSON serialization helpers
- HTTP client wrapper

This module is foundational because many other modules depend on its shared
functions.

#### Runtime role

`utils.py` is involved throughout the runtime:

- startup logging configuration
- loading feed endpoint URLs from disk
- normalizing article, feed, and sitemap URLs
- filtering likely non-article sitemap URLs
- serializing structured data into JSON strings for DB storage
- downloading feeds, sitemaps, and article pages

---

#### Constants

##### `TRACKING_PARAMS`
Set of query parameters removed during URL normalization, such as:

- `utm_source`
- `utm_medium`
- `fbclid`
- `gclid`

Purpose:
remove tracking noise so URLs deduplicate more reliably.

##### `BLOCKED_EXTENSIONS`
File extensions considered unlikely to be article pages, such as:

- images
- PDFs
- archives
- XML/JSON/text feeds

Used by `is_probably_content_url()`.

##### `BLOCKED_PATH_MARKERS`
Path fragments that usually represent index-like pages rather than article
content, such as:

- `/tag/`
- `/category/`
- `/author/`
- `/feed`

Used to reduce sitemap noise before article records are created.

---

#### Functions

##### `configure_logging(level: str) -> None`
Initializes application logging with:

- a resolved logging level
- a consistent message format

Role in runtime:
called from `main.py` before the pipeline starts so all later modules emit
structured logs.

##### `load_nonempty_lines(file_path: Path) -> list[str]`
Reads a text file and returns only meaningful lines.

Behavior:

- strips whitespace
- ignores empty lines
- ignores comment lines starting with `#`

Role in runtime:
used by `register_feed_endpoints()` to load feed URLs from the configured file.

##### `normalize_url(url: str) -> str`
Normalizes URLs into a more stable, deduplicated form.

Behavior:

- trims whitespace
- lowercases scheme and netloc
- removes trailing slash from path except root
- removes tracking query parameters
- drops fragments

Role in runtime:
one of the most important helper functions in the project. It is used when
storing:

- feed URLs
- sitemap URLs
- article URLs
- canonical article URLs

This directly improves deduplication quality.

##### `domain_from_url(url: str) -> str`
Extracts the domain from a URL and removes a leading `www.`.

Role in runtime:
used when creating or identifying `sources`.

##### `base_url_from_url(url: str) -> str`
Builds a root URL from a full URL.

Example:

- input: `https://example.com/path/page`
- output: `https://example.com`

Role in runtime:
used when creating a source record and when checking default sitemap locations.

##### `is_probably_content_url(url: str) -> bool`
Heuristically decides whether a URL is likely to be an article/content page.

Checks:

- scheme must be `http` or `https`
- extension must not be in blocked extension set
- path must not contain blocked markers

Role in runtime:
used during sitemap ingestion to reduce junk URLs before inserting articles.

##### `sha256_text(text: str) -> str`
Returns a SHA-256 hex digest of article text.

Role in runtime:
used during enrichment to track content identity and support future deduplication
or change detection.

##### `json_dump(value: object) -> str`
Serializes Python objects to JSON text with UTF-8 friendly output.

Role in runtime:
used mainly to store indicators and JSON-list metadata inside text DB fields.

##### `json_load_list(value: str | None) -> list[str]`
Safely parses a JSON string expected to contain a list.

Behavior:

- returns `[]` on empty input
- returns `[]` on JSON decode failure
- coerces list elements to strings

Role in runtime:
used when merging article discovery metadata.

---

#### Class: `HttpClient`

##### Responsibility
Provides a minimal wrapper around `curl_cffi.requests.Session()` for fetching
content.

This class standardizes:

- timeout handling
- browser impersonation
- redirect behavior
- response error checking

##### `__init__(self, timeout: int, impersonate: str) -> None`
Stores runtime settings and creates a reusable HTTP session.

Role in runtime:
instantiated once in `run_pipeline()` and reused for all HTTP requests.

##### `get_bytes(self, url: str) -> bytes`
Fetches a URL and returns raw response bytes.

Used for:

- feed downloads
- sitemap downloads

Raises an exception if HTTP status is 400 or higher.

##### `get_text(self, url: str) -> str`
Fetches a URL and returns response text.

Used for:

- `robots.txt`
- article HTML pages

Raises an exception if HTTP status is 400 or higher.

#### Why this module matters

`utils.py` provides the glue functions that keep the rest of the code clean.
Without it, URL handling, JSON safety, request logic, and logging would be
duplicated across multiple modules.

---

### `db.py`

#### Responsibility

`db.py` is the persistence layer of the project. It is responsible for:

- opening the PostgreSQL connection
- creating the database schema
- inserting and updating records
- retrieving work items for the pipeline
- tracking endpoint/article processing state

This module is the interface between the pipeline logic and the database.

#### Runtime role

Almost every stage of the runtime depends on `db.py`:

- startup initializes schema
- feed registration inserts endpoints
- feed ingestion inserts/updates sources and articles
- sitemap ingestion inserts/updates endpoints and articles
- enrichment updates article content and status
- final reporting reads summary counts

---

#### Functions

##### `get_connection(dsn: str) -> psycopg.Connection`
Creates and returns a PostgreSQL connection using psycopg.

Important detail:
it uses `dict_row` so result rows behave like dictionaries. This simplifies
later code because pipeline functions can access columns by name.

Role in runtime:
called once from `run_pipeline()`.

---

#### Schema management

##### `init_db(conn: psycopg.Connection) -> None`
Creates the required tables and indexes if they do not already exist.

Tables created:

- `sources`
- `discovery_endpoints`
- `articles`

Indexes created:

- `idx_discovery_endpoints_source_id`
- `idx_articles_source_id`
- `idx_articles_status`
- `idx_articles_published_at`

Role in runtime:
called at the start of every run to ensure the database is ready.

---

#### Source functions

##### `upsert_source(conn, *, domain: str, base_url: str, name: str) -> dict`
Inserts a source if it does not exist, or updates it if the domain already
exists.

Conflict key:

- `domain`

Update behavior:

- preserves existing values if new ones are empty
- refreshes `updated_at`

Role in runtime:
used during feed and sitemap processing whenever a source needs to be created or
linked.

##### `list_sources(conn) -> list[dict]`
Returns all source rows ordered by domain.

Role in runtime:
used before sitemap discovery so the pipeline knows which websites to inspect.

---

#### Endpoint functions

##### `upsert_endpoint(conn, *, endpoint_type: str, url: str, source_id: int | None = None) -> dict`
Inserts or updates a discovery endpoint.

Conflict key:

- `(endpoint_type, url)`

Update behavior:

- preserves existing `source_id` unless a new one is provided
- updates `updated_at`

Role in runtime:
used for both feed and sitemap endpoint registration.

##### `list_endpoints(conn, endpoint_type: str) -> list[dict]`
Returns all endpoints of a given type.

Role in runtime:
used by:

- `ingest_feeds()` for `feed`
- `ingest_sitemaps()` for `sitemap`

##### `mark_endpoint_success(conn, endpoint_id: int) -> None`
Marks a feed or sitemap endpoint as successfully processed.

Updates:

- `last_checked_at`
- `last_success_at`
- clears `last_error`

Role in runtime:
called after a successful feed or sitemap run.

##### `mark_endpoint_error(conn, endpoint_id: int, error: str) -> None`
Marks endpoint processing failure.

Updates:

- `last_checked_at`
- `last_error`
- `updated_at`

Role in runtime:
called if feed or sitemap fetching/parsing fails.

---

#### Article functions

##### `upsert_article(...) -> int`
Creates or updates an article record.

Input includes:

- `source_id`
- `url`
- optional metadata
- discovery metadata JSON fields

Behavior:

1. checks whether the article already exists by URL
2. if it exists:
   - fills missing metadata where possible
   - updates discovery metadata
   - updates `last_seen_at`
3. otherwise:
   - inserts a new row with status `discovered`

Role in runtime:
core persistence function used by both feed and sitemap ingestion.

##### `get_article_by_url(conn, url: str) -> dict | None`
Returns a single article row by URL if it exists.

Role in runtime:
used before upserting to merge discovery metadata intelligently.

##### `get_pending_articles(conn, limit: int) -> list[dict]`
Returns candidate articles for enrichment.

Selection rules:

- `article_text IS NULL`
- `status IN ('discovered', 'error')`

Ordering:
newer/most relevant rows first based on publication or first-seen timing.

Role in runtime:
drives the enrichment queue.

##### `mark_article_enriched(...) -> None`
Updates an article after successful HTML fetching and extraction.

Writes:

- canonical URL
- title
- publication date
- article text
- text hash
- indicator JSON
- fetched timestamp
- status `enriched`
- clears previous error

Role in runtime:
final success state transition for article processing.

##### `mark_article_error(...) -> None`
Marks an article as failed during enrichment.

Writes:

- `fetched_at`
- status `error`
- error message

Role in runtime:
allows failed items to be tracked and retried later.

##### `get_counts(conn) -> dict`
Returns aggregate counts for:

- total articles
- enriched articles
- error articles
- discovered articles

Role in runtime:
used at the end of the run for summary logging.

#### Why this module matters

`db.py` defines the system of record. Without it, the pipeline would have no
state, no deduplication, no history, and no retry behavior.

---

### `feeds.py`

#### Responsibility

`feeds.py` parses RSS/Atom feed content into structured Python objects that the
pipeline can store in PostgreSQL.

It converts raw feed bytes into:

- source/site metadata
- normalized feed item records

#### Runtime role

This module is used during feed ingestion after a feed URL is downloaded. It
does not perform any HTTP requests itself. It only parses feed content and
returns structured results to `pipeline.py`.

---

#### Dataclasses

##### `FeedItem`
Represents one article entry from a feed.

Fields:

- `url`
- `title`
- `summary`
- `published_at`

Role in runtime:
each `FeedItem` becomes a candidate article to insert/update in the database.

##### `FeedParseResult`
Represents the parsed output of a full feed.

Fields:

- `site_url`
- `site_title`
- `items`

Role in runtime:
used by the pipeline to:

- associate the feed with a source
- store discovered articles

---

#### Functions

##### `_to_datetime(struct_time_obj) -> datetime | None`
Converts feedparser time structures into timezone-aware UTC `datetime` objects.

Role in runtime:
normalizes feed dates before database storage.

##### `parse_feed(content: bytes) -> FeedParseResult`
Parses raw feed bytes using `feedparser`.

Behavior:

- extracts feed-level site URL and title
- normalizes the site URL
- loops through feed entries
- normalizes each entry URL
- extracts title, summary, and publication time
- skips entries without usable URLs

Role in runtime:
main feed parsing function called from `ingest_feeds()`.

#### Why this module matters

`feeds.py` separates feed parsing from orchestration and storage. This keeps
feed-specific logic simple, reusable, and easy to test in isolation.

---

### `sitemaps.py`

#### Responsibility

`sitemaps.py` handles sitemap discovery and sitemap parsing.

It supports:

- reading sitemap locations from `robots.txt`
- falling back to `/sitemap.xml`
- parsing XML sitemap indexes
- parsing XML URL sets
- handling gzip-compressed sitemaps
- extracting URL and last modification timestamps

#### Runtime role

This module is used in two distinct phases:

1. sitemap endpoint discovery for known sources
2. sitemap ingestion for collecting article candidate URLs

It is central to broadening coverage beyond RSS/Atom feeds.

---

#### Dataclass

##### `SitemapItem`
Represents one URL entry found in a sitemap.

Fields:

- `url`
- `lastmod_at`

Role in runtime:
each `SitemapItem` becomes a candidate article for insertion into the database.

---

#### Helper functions

##### `_local_name(tag: str) -> str`
Extracts the local XML tag name and ignores namespace prefixes.

Example:
turns namespaced tags like `{http://...}urlset` into `urlset`.

Role in runtime:
allows XML parsing to work across namespaced sitemap files.

##### `_child_text(node: ET.Element, name: str) -> str | None`
Returns trimmed text from a named child element if present.

Role in runtime:
used to read `<loc>` and `<lastmod>` values from sitemap XML.

##### `_parse_datetime(value: str | None) -> datetime | None`
Parses ISO-like datetime strings from sitemaps.

Behavior:

- accepts `Z` timezone suffix
- returns UTC if datetime is naive
- returns `None` on parse failure

Role in runtime:
used when storing sitemap-provided modification times.

##### `_decode_sitemap_bytes(body: bytes, url: str) -> str`
Decodes sitemap content into text.

Behavior:

- detects gzip by file extension or magic bytes
- decompresses if necessary
- decodes as UTF-8 with replacement on invalid bytes

Role in runtime:
prepares downloaded sitemap content for XML parsing.

---

#### Public functions

##### `discover_sitemap_endpoints(http_client, base_url: str) -> list[str]`
Discovers sitemap URLs for a given source.

Behavior:

1. requests `robots.txt`
2. extracts lines starting with `Sitemap:`
3. normalizes all discovered sitemap URLs
4. adds fallback `<base_url>/sitemap.xml`
5. deduplicates the final list

Error handling:
if `robots.txt` retrieval fails, it silently continues with the fallback.

Role in runtime:
used by `discover_sitemaps_for_sources()` in `pipeline.py`.

##### `iter_sitemap_urls(http_client, sitemap_url: str, max_urls: int) -> list[SitemapItem]`
Fetches and parses one sitemap endpoint and any nested sitemaps.

Behavior:

- starts from the provided sitemap URL
- tracks already-seen sitemaps
- fetches and parses sitemap XML
- if it is a `sitemapindex`, queues nested sitemap URLs
- if it is a `urlset`, extracts page URLs and `lastmod`
- stops after collecting `max_urls`

Important detail:
despite the name `iter_sitemap_urls`, it returns a full list rather than a
Python iterator.

Role in runtime:
used by `ingest_sitemaps()` to collect candidate article URLs for storage.

#### Why this module matters

Many websites publish more content in sitemaps than in feeds. This module is
what expands discovery coverage beyond the limited set of recent feed entries.

---

### `articles.py`

#### Responsibility

`articles.py` extracts readable article content and metadata from raw HTML using
`trafilatura`.

It converts full page HTML into structured article extraction results.

#### Runtime role

This module is used during article enrichment, after a pending article URL is
downloaded. It does not fetch pages itself; it only parses HTML and extracts the
relevant content.

---

#### Dataclass

##### `ArticleExtractionResult`
Represents the parsed output from an article page.

Fields:

- `text`
- `title`
- `canonical_url`
- `published_at`

Role in runtime:
returned to `pipeline.py`, which then validates and stores the values.

---

#### Functions

##### `_parse_metadata_date(value: str | None) -> datetime | None`
Parses metadata date strings into timezone-aware datetimes.

Behavior:

- accepts `Z` suffix
- uses `datetime.fromisoformat()`
- normalizes naive datetimes to UTC
- returns `None` on parse failure

Role in runtime:
used for article publication date extraction.

##### `extract_article(html: str, url: str) -> ArticleExtractionResult`
Main article extraction function.

Behavior:

1. runs `trafilatura.extract_metadata()` to collect metadata
2. runs `trafilatura.extract()` to collect the main readable text
3. extracts:
   - title
   - canonical URL
   - publication date
4. normalizes canonical URL if present
5. returns a structured `ArticleExtractionResult`

Current extraction settings favor cleaner content:

- comments excluded
- images excluded
- links excluded
- `favor_precision=True`

Role in runtime:
called by `enrich_pending_articles()` for each fetched article page.

#### Why this module matters

This module is where raw web pages are turned into useful article records. It is
the key transformation step between URL discovery and final text enrichment.

---

### `indicators.py`

#### Responsibility

`indicators.py` performs simple regex-based extraction of structured indicators
from article text.

Currently supported indicator types:

- CVEs
- IPv4 addresses
- email addresses
- common cryptographic hash lengths

#### Runtime role

This module runs after article text has already been extracted. It does not work
with HTML directly; it works with the cleaned article body text.

Its output is stored in the database in `indicators_json`.

---

#### Regex patterns

##### `CVE_RE`
Matches CVE identifiers in the format:

- `CVE-YYYY-NNNN`
- supports 4 to 7 digits in the final portion
- case-insensitive

##### `IP_RE`
Matches IPv4 addresses.

##### `EMAIL_RE`
Matches email addresses.

##### `HASH_RE`
Matches hexadecimal strings of common lengths:

- 32 chars
- 40 chars
- 64 chars

These correspond roughly to common MD5, SHA-1, and SHA-256 representations.

---

#### Functions

##### `extract_indicators(text: str) -> dict`
Extracts and returns structured indicator lists from article text.

Behavior:

- returns empty lists for empty input
- finds all regex matches
- deduplicates values using `set`
- sorts results
- uppercases CVE values for consistency

Return shape:

```json
{
  "cves": [],
  "ips": [],
  "emails": [],
  "hashes": []
}