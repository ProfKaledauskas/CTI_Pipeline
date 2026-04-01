# Architecture

## Purpose

`intel_pipeline` is a local-first ingestion pipeline for collecting article data
from cyber and news sources.

The current architecture is designed to do one thing well:

- discover article URLs from known sources
- fetch article content
- extract basic structured information
- store results in PostgreSQL

It is intentionally simple and modular so it can later evolve into:
- a scheduled collector
- an enrichment service
- an OpenCTI feeder
- a broader threat-intelligence pipeline

---

## System Overview

The system currently has four logical layers:

1. Configuration layer
2. Discovery layer
3. Enrichment layer
4. Persistence layer

### 1. Configuration layer
Defines runtime settings such as:
- database connection
- feed file path
- request timeout
- sitemap limits
- enrichment batch size

Primary module:
- `config.py`

### 2. Discovery layer
Finds candidate article URLs from:
- RSS/Atom feeds
- sitemaps

Primary modules:
- `feeds.py`
- `sitemaps.py`
- parts of `pipeline.py`

### 3. Enrichment layer
Fetches full article pages and extracts:
- article text
- title
- canonical URL
- publication date
- regex-based indicators

Primary modules:
- `articles.py`
- `indicators.py`
- parts of `pipeline.py`

### 4. Persistence layer
Stores and updates:
- sources
- endpoints
- articles
- statuses
- errors

Primary module:
- `db.py`

---

## Architectural Principles

The current design follows these principles:

### 1. Local-first development
The scraper runs locally on the developer machine.
Only PostgreSQL runs in Docker.

Why:
- simpler debugging
- faster iteration
- less setup complexity

### 2. Clear module boundaries
Each module has one main responsibility.

Why:
- easier maintenance
- easier testing
- easier future refactoring

### 3. Incremental ingestion
The system is not a one-time crawler.
It is designed to run repeatedly.

Why:
- first run builds backlog
- later runs process only new or failed items

### 4. Store first, refine later
The current focus is reliable data collection, not perfect intelligence parsing.

Why:
- storage and collection quality must be stable before downstream enrichment

---

## Component-Level Design

## `main.py`

### Role
Entry point of the application.

### Responsibility
Starts the pipeline after configuring logging.

### How it fits
This module is intentionally small.
It does not contain business logic.
It only starts the application.

---

## `pipeline.py`

### Role
Central orchestrator of the system.

### Responsibility
Coordinates the full execution flow:
1. register feed endpoints
2. ingest feeds
3. discover sitemap endpoints
4. ingest sitemaps
5. enrich pending articles

### Why it exists
Without `pipeline.py`, each module would know too much about the others.
This file acts as the workflow controller.

### Design choice
Business flow is centralized here, while parsing and database logic remain
separate.

---

## `config.py`

### Role
Runtime settings holder.

### Responsibility
Defines:
- DB connection values
- request behavior
- processing limits
- file locations
- logging level

### Design choice
Settings are read from environment variables with defaults.
This keeps the code flexible without introducing extra complexity.

---

## `utils.py`

### Role
Shared helper layer.

### Responsibility
Provides:
- URL normalization
- domain extraction
- base URL extraction
- JSON helpers
- content hashing
- logging setup
- reusable HTTP client
- basic URL filtering

### Why it exists
These functions are cross-cutting concerns used by many modules.
Keeping them in one place reduces duplication.

### Important architectural function
`normalize_url(...)` is critical because deduplication depends heavily on URL
consistency.

---

## `db.py`

### Role
Persistence layer.

### Responsibility
Owns all SQL logic:
- connect
- initialize schema
- insert/update sources
- insert/update endpoints
- insert/update articles
- query pending rows
- mark statuses and errors

### Why it exists
The database should not be manipulated directly from parsing modules.
This keeps storage concerns isolated.

### Design choice
Plain `psycopg` is used instead of an ORM.

Reason:
- easier to inspect
- easier to debug
- lower complexity for the current stage

---

## `feeds.py`

### Role
Feed parser.

### Responsibility
Transforms raw RSS/Atom XML into structured Python objects.

### Internal flow
- `parse_feed(...)` is the main entry point
- feed metadata is extracted from the parsed feed object
- feed entries are converted into `FeedItem` objects
- timestamps are normalized with `_to_datetime(...)`
- URLs are normalized before returning

### Why it exists
The rest of the pipeline should not need to understand feed XML formats.

---

## `sitemaps.py`

### Role
Sitemap discovery and parsing layer.

### Responsibility
Handles:
- discovering sitemap endpoints
- parsing sitemap XML
- parsing nested sitemap indexes
- extracting URL entries
- reading optional `<lastmod>` values

### Internal flow
- `discover_sitemap_endpoints(...)` checks `robots.txt`
- it also adds `/sitemap.xml` as a fallback
- `iter_sitemap_urls(...)` walks through sitemap files
- nested sitemap indexes are processed using a queue
- gzipped sitemap files are supported

### Why it exists
Feeds usually provide freshness, but sitemaps provide broader coverage.

---

## `articles.py`

### Role
Article extraction layer.

### Responsibility
Converts raw HTML into structured article data.

### Extracted fields
- article text
- title
- canonical URL
- publication date

### Internal flow
- `extract_article(...)` is the main entry point
- `trafilatura.extract(...)` extracts readable article text
- `trafilatura.extract_metadata(...)` extracts metadata
- `_parse_metadata_date(...)` normalizes date values

### Why it exists
The pipeline needs readable text, not raw HTML.

---

## `indicators.py`

### Role
Basic IOC extraction layer.

### Responsibility
Finds simple threat indicators using regex:
- CVEs
- IPv4 addresses
- email addresses
- hashes

### Internal flow
- `extract_indicators(...)` scans the extracted text
- regex patterns are applied
- matches are deduplicated
- structured results are returned

### Design choice
Regex-only extraction is intentionally limited but deterministic and fast.

---

## Data Flow

The current system uses a staged data flow.

## Stage 1: Feed registration
Input:
- `Resources/rss_urls.txt`

Output:
- feed endpoints stored in `discovery_endpoints`

Handled by:
- `pipeline.register_feed_endpoints(...)`
- `db.upsert_endpoint(...)`

---

## Stage 2: Feed ingestion
Input:
- known feed endpoints

Output:
- article URLs and metadata stored in `articles`

Handled by:
- `pipeline.ingest_feeds(...)`
- `feeds.parse_feed(...)`
- `db.upsert_article(...)`

---

## Stage 3: Sitemap endpoint discovery
Input:
- known sources

Output:
- sitemap endpoints stored in `discovery_endpoints`

Handled by:
- `pipeline.discover_sitemaps_for_sources(...)`
- `sitemaps.discover_sitemap_endpoints(...)`
- `db.upsert_endpoint(...)`

---

## Stage 4: Sitemap ingestion
Input:
- known sitemap endpoints

Output:
- more candidate article URLs stored in `articles`

Handled by:
- `pipeline.ingest_sitemaps(...)`
- `sitemaps.iter_sitemap_urls(...)`
- `utils.is_probably_content_url(...)`
- `db.upsert_article(...)`

---

## Stage 5: Article enrichment
Input:
- articles without extracted content

Output:
- enriched article rows with text and indicators

Handled by:
- `pipeline.enrich_pending_articles(...)`
- `articles.extract_article(...)`
- `indicators.extract_indicators(...)`
- `db.mark_article_enriched(...)`

---

## Data Model

The current system uses three core tables.

## `sources`

### Purpose
Represents a website or content source.

### Stores
- domain
- display name
- base URL
- timestamps

### Example
- `thehackernews.com`
- `bleepingcomputer.com`

---

## `discovery_endpoints`

### Purpose
Represents discovery entry points.

### Stores
- feed URLs
- sitemap URLs
- endpoint type
- source association
- success/failure tracking

### Why this table matters
It separates:
- where URLs are discovered from
from:
- the article URLs themselves

---

## `articles`

### Purpose
Represents discovered content candidates and enriched article records.

### Stores
- normalized URL
- canonical URL
- title
- summary
- publication date
- lastmod from sitemap
- extracted text
- content hash
- indicators
- status
- errors
- discovery provenance

### Why this table matters
This is the central working table of the pipeline.

---

## Discovery Provenance

The system tracks where an article was found.

Fields:
- `discovered_via_json`
- `discovery_sources_json`

### Example
A row might indicate:
- discovered via `feed`
- discovered via `sitemap`
- discovered from specific endpoint URLs

### Why it matters
This helps:
- audit collection paths
- compare feed coverage vs sitemap coverage
- troubleshoot bad sources

---

## Execution Model

The current execution model is synchronous and batch-based.

### What happens in one run
A single run:
- processes all current feed endpoints
- processes all current sitemap endpoints
- enriches a limited batch of pending articles

### What ends a run
A run ends when:
- feed processing is complete
- sitemap processing is complete
- enrichment reaches the configured limit or no pending articles remain

### Why this model is acceptable now
It is simple, predictable, and easy to debug.

---

## Deduplication Strategy

Current deduplication is URL-based.

### Primary mechanism
- `articles.url` is unique
- URLs are normalized before insertion

### What normalization does
- lowercases scheme and host
- removes fragments
- removes tracking parameters
- normalizes path shape

### Current limitation
Different URLs that point to the same content may still be stored separately.

Future improvements may use:
- canonical URL reconciliation
- content-hash similarity
- source-specific URL normalization rules

---

## Failure Handling

The current system records failures instead of hiding them.

## Endpoint failures
For feeds and sitemaps:
- `last_checked_at` is updated
- `last_error` stores the error message

## Article enrichment failures
For articles:
- `status` becomes `error`
- `error` stores the reason
- `fetched_at` is updated

### Why this matters
The pipeline should be inspectable.
Failure visibility is essential for source maintenance.

---

## Operational Controls

The pipeline behavior is controlled by a few key settings.

## `INTEL_REQUEST_TIMEOUT`
Controls how long HTTP requests may take before failing.

## `INTEL_SLEEP_SECONDS`
Adds a delay between processing actions.

Purpose:
- reduce request burstiness
- be less aggressive toward source sites

## `INTEL_MAX_SITEMAP_URLS_PER_SOURCE`
Limits sitemap expansion.

Purpose:
- prevent very large sources from dominating runtime

## `INTEL_ENRICH_LIMIT_PER_RUN`
Limits article enrichment per run.

Purpose:
- keep runtime manageable
- support incremental backlog processing

## `INTEL_MIN_ARTICLE_LENGTH`
Rejects poor extraction results.

Purpose:
- avoid saving obviously broken or empty content

---

## Why PostgreSQL Runs in Docker

PostgreSQL is containerized, while the scraper runs locally.

### Reason
This approach gives:
- easy DB startup
- consistent environment
- no local PostgreSQL installation
- simple local development

### Scope
Docker is currently infrastructure support only.
It is not part of the scraping logic.

---

## Why the Python App Runs Locally

The Python app currently runs outside Docker.

### Reason
This makes it easier to:
- edit code
- debug quickly
- test changes
- inspect logs in real time

This is the best trade-off for the current stage.

---

## Boundaries of the Current Architecture

What the architecture currently does well:
- structured ingestion
- modular parsing
- persistent storage
- repeatable runs

What it does not yet do:
- distributed execution
- queue-based processing
- source-specific parser overrides
- advanced intelligence modeling
- OpenCTI export

These are future layers, not current requirements.

---

## Future Evolution Path

The current architecture is a base layer.
Likely next additions are:

1. `.env` auto-loading
2. stronger deduplication
3. more indicator types
4. source configuration registry
5. retry/backoff policies
6. scheduled execution
7. OpenCTI/STIX transformation layer

The current structure already supports these additions without major redesign.

---

## Summary

The current architecture is intentionally simple, modular, and incremental.

It separates:
- configuration
- HTTP utilities
- parsing
- enrichment
- persistence
- orchestration

That separation is what makes the project maintainable.

At this stage, the architecture is successful if it can:
- discover URLs reliably
- enrich article content reliably
- save everything cleanly
- expose errors clearly

That goal has been achieved for the current milestone.