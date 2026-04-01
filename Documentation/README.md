# Intel Pipeline

`intel_pipeline` is a local-first cyber content ingestion pipeline that collects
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

The pipeline runs in this order:

1. Load feed URLs from `Resources/rss_urls.txt`
2. Register those feed URLs in the database
3. Fetch and parse each feed
4. Store article URLs found in feeds
5. Discover sitemap endpoints for known sources
6. Fetch and parse sitemap files
7. Store candidate article URLs found in sitemaps
8. Select pending articles from the database
9. Fetch article HTML
10. Extract article text and metadata
11. Extract regex indicators
12. Update the database

---

## Project Structure

```text
intel_pipeline/
├── docker-compose.yml
├── requirements.txt
├── .env                      # optional, only if you export/load variables yourself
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