# CTI Pipeline

A multi-source **threat-intelligence aggregation platform**. It ingests open
sources (RSS/Atom, Reddit, structured IOC feeds), extracts and normalises
indicators, labels every article with an AI model, clusters what it finds, and exports it as **STIX 2.1**
for an OpenCTI instance. A FastAPI backend + React dashboard sit on top.

It started as a cyber-only RSS scraper; it is now a general intelligence
aggregator (cyber, political, terrorism, military/espionage) with cyber as the
deepest-tooled domain.

---

## Architecture at a glance

Everything is a set of **daemon threads around a PostgreSQL backbone**. Postgres
is not just storage — it's the coordination layer: workers pull work with
`SELECT … FOR UPDATE SKIP LOCKED`, so scaling out enrichment is just running
more worker threads (no external queue/broker).

```mermaid
flowchart LR
    subgraph Sources
      RSS[RSS / Atom / Reddit]
      FEEDS["Structured IOC feeds<br/>CISA KEV · abuse.ch · Spamhaus"]
      APIS[EPSS · KEV · NVD]
    end

    RSS --> GATHER[Gather]
    GATHER -->|discovered| DB[(PostgreSQL)]
    DB -->|SKIP LOCKED| ENRICH[Enrich + AI label × N]
    ENRICH --> DB
    FEEDS --> PERIODIC[Periodic jobs]
    APIS --> PERIODIC
    PERIODIC --> DB
    DB --> EXPORT[STIX export]
    EXPORT --> OPENCTI[(OpenCTI / files)]
    DB --> API[FastAPI]
    API --> UI[React dashboard]
```

The whole pipeline runs **inside the web process** as managed threads (start/stop
from the UI), so the deployable unit is just `postgres` + `web`.

---

## Processing stages

| Stage | Thread(s) | What it does |
|---|---|---|
| **Gather** | 1 | Polls feeds, dedupes URLs, drops structurally irrelevant links (path rules, too old), and inserts new ones as `discovered`. |
| **Enrich** | N (self-balancing) | Fetches full HTML, extracts article text/date, extracts typed IOCs (regex), dedupes (exact + fuzzy), then **AI-labels** the article — topics/relevance, sectors, countries, actors and confidence in one call — and writes normalised indicators. |
| **Periodic jobs** | 1 | On their own timers: structured IOC feeds, CVE enrichment (EPSS/KEV/NVD), **incident clustering**, and the re-label pass for articles whose AI call failed. |
| **Export** | 1 (optional) | Builds a STIX 2.1 bundle per article and ships it to files or OpenCTI. |

Article lifecycle: `discovered → enriched` (or `filtered` / `outdated` /
`error`, or `pending` while a failed AI call awaits retry); near/exact
duplicates are folded into a canonical article.

---

## Technologies — what, where, why

The interesting engineering is in **surviving the open web** and **turning prose
into structured intel**. Chosen for those two problems:

**Ingestion & anti-bot**
- **curl_cffi** (`http/client.py`) — HTTP client that impersonates Chrome's
  TLS/JA3 fingerprint. Most WAFs fingerprint the TLS handshake, not just the
  User-Agent; a plain `requests` call is flagged instantly, curl_cffi isn't.
- **Patchright** (patched Playwright, `http/browser.py`) — headless-Chromium
  **fallback**. When curl_cffi hits a JS-rendered page or a challenge (403/429/
  Cloudflare), the fetch escalates to a real browser. Routing is sticky per
  domain so we don't pay browser cost on sites that don't need it.
- **Protego** (`http/robots.py`) — robots.txt compliance.
- **feedparser** — RSS/Atom parsing.

**Extraction**
- **trafilatura** + **htmldate** + **lxml** (`core/articles.py`) — strips
  boilerplate to main article text and resolves a real publish date.
- **iocsearcher** (`analysis/indicators.py`) — typed IOC extraction (hashes,
  IPv4/6, domains, URLs, CVEs, ATT&CK TTPs, crypto wallets, registry keys) with
  defang/rearm. Chosen over hand-rolled regex + iocextract for correct typing
  and a broader indicator set. Domains/URLs are **defang-gated** (only kept when
  the author defanged them, e.g. `evil[.]com`) to avoid citing benign links.
- **MITRE ATT&CK** via **mitreattack-python** (`analysis/mitre_loader.py`) —
  threat-actor group names + aliases, merged with a curated fallback list. Used
  to **canonicalize** the actors the AI names (e.g. "Midnight Blizzard" → APT29)
  so STIX intrusion-set ids stay stable. Refreshed every 30 days.

**Analysis**
- **AI labeling** (`analysis/ai_labeler.py`, OpenRouter) — one chat-completion
  per article returns the **context-dependent judgments**: topics (the
  relevance gate), CISA sectors *attacked*, countries central to the event,
  threat actors actually discussed, and a **confidence** score per label. This
  is the split that matters: the AI owns judgment; it is **never shown an
  indicator**, so it cannot add, drop, or mutate an IOC. Model-agnostic
  (any OpenRouter slug; default `openai/gpt-4o-mini`). On failure the article
  is parked `pending` and retried. There is no keyword fallback: an
  OpenRouter key is required.
- **SimHash** (custom, `utils.py`) — 64-bit fingerprint with 4×16-bit banding
  for near-duplicate detection; catches the same story syndicated/reworded
  across sources that exact-hash dedup misses.
- **Union-find** (custom, `analysis/incidents.py`) — clusters articles into
  *incidents* by shared strong IOCs + actor∧CVE within a time window.
- **Taxonomy** (`analysis/taxonomy.py`) — the canonical topic, sector, country
  and actor names the AI's output is snapped to, plus the per-label terms used
  only to find **evidence snippets** (where in the text a label is mentioned).

**Storage & concurrency**
- **PostgreSQL** + **psycopg 3** + **psycopg-pool** — the single backbone.
  Label/indicator blobs are JSONB with GIN indexes (label filters), and
  `pg_trgm` indexes serve the feed's substring search. IOCs are normalised (`indicators` ↔ `article_indicators` / `feed_indicators`) for
  cross-source correlation and confidence. `FOR UPDATE SKIP LOCKED` makes
  Postgres double as the work queue.
- **threading** (not asyncio) — the workload is I/O-bound fetches + a shared DB;
  threads + SKIP LOCKED keep the model simple and horizontally scalable.

**Export & serving**
- **stix2** + **pycti** (`stix_export.py`, `export/`) — STIX 2.1 bundles with
  **deterministic ids** so OpenCTI de-duplicates on re-import. Per-IOC
  confidence is boosted by cross-source corroboration; the AI's attribution
  confidence rides along as STIX `confidence` on the Report and the
  Intrusion-Set / Location / sector Identity objects.
- **FastAPI** + **uvicorn** (`web/server.py`) — REST API and serves the SPA.
- **React** + **Vite** (`ui/`) — dashboard (feed, CVEs, IOC feeds, incidents,
  sources, pipeline ops).

**External enrichment**: FIRST.org **EPSS** (exploit probability), CISA **KEV**
(known-exploited), **NVD** (CVSS, rate-limited trickle), **abuse.ch**
(ThreatFox/URLhaus/Feodo), **Spamhaus** DROP.

---

## Intelligence model

- **Division of labour: AI judges, regex extracts.** Anything that needs
  *reading* the article — topics/relevance, which sector was attacked, which
  countries and actors matter, how confident we are — is done by the AI.
  Anything that must be an **exact, trustworthy string** — IOCs, IPs, domains,
  hashes, CVEs, TTPs — stays deterministic (iocsearcher + defang-gating). The AI
  never sees an indicator, so STIX indicator values can't be corrupted by a
  model. This is what makes the exported data safe to trust.
- **Relevance = classification.** There is no separate on/off filter: every
  article is classified into topics (`cyber`, `political`, `terrorism`,
  `military`). Zero topics → `filtered` as *no intel relevance*.
- **Confidence is context-derived.** The AI scores its own attributions
  (overall + per actor/sector/country); those scores become STIX `confidence`
  on export. Per-IOC confidence stays deterministic (defang + corroboration).
- **Indicators are first-class and normalised.** One row per unique IOC, linked
  to every article/feed that cites it, each with a confidence score. An IOC seen
  across many independent sources scores higher (corroboration).
- **Structured feeds are peers of articles.** CISA KEV / abuse.ch / Spamhaus
  land straight in the indicator tables as high-confidence, pre-labelled data;
  an IOC that appears in *both* a feed and our articles is top-signal.
- **CVEs are enriched, not just extracted** — EPSS + KEV + CVSS, ranked by risk.
- **Incidents** group the same event/campaign across sources; periodic digests
  and generic shared services (Telegram/GitHub/…) are excluded so they don't
  merge unrelated stories.

---

## Running it

The only prerequisite is **Docker** (with the compose plugin). Python 3.12,
Node 22, Postgres and Chromium all run in containers.

```bash
make up      # full stack → http://localhost:8000 (creates .env on first run)
make dev     # dev mode: backend hot reload on :8000 + Vite HMR on :5173
make logs    # follow backend logs
make psql    # Postgres shell
make down    # stop everything
make reset-db  # stop and DELETE all data volumes
```

Without `make`: `docker compose up --build` (prod-like) or
`docker compose -f docker-compose.yaml -f docker-compose.dev.yaml up --build` (dev).

The Docker image builds the React UI itself (multi-stage), so no host Node is
needed. In dev mode `src/` and `ui/` are bind-mounted — edit on the host,
changes reload automatically. A backend reload restarts the process, which
stops a running pipeline.

The pipeline is started/stopped from the dashboard's **Pipeline** tab (or
`POST /api/pipeline/start`); it creates the schema on start. `POST /api/db/init`
creates it on demand (idempotent).

**Native setup (optional, no Docker for the app)** — needs Python **3.12**
(`.python-version`) and Node **22** (`.nvmrc`); distro defaults are often too
old. Postgres can still come from `docker compose up -d postgres` (set
`INTEL_DB_HOST=127.0.0.1` in `.env`).

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt && patchright install chromium
PYTHONPATH=src uvicorn intel_pipeline.web:app --reload   # backend on :8000
cd ui && nvm use && npm install && npm run dev            # Vite on :5173
```

Configuration is entirely environment-driven (`INTEL_*` vars, loaded from
`.env`); see `src/intel_pipeline/config.py` for the full list and defaults.

**AI labeling is required**: set `OPENROUTER_API_KEY` in `.env` (model via
`INTEL_AI_LABEL_MODEL`). Without it the pipeline refuses to start enrichment
and the Pipeline tab shows why. Each enriched article costs one OpenRouter
call. To relabel articles labeled by an older model (or by the keyword
classifiers this project used to have), run `scripts/backfill_ai_labels.py`.

Python dependencies: `requirements.in` lists the direct ones;
`requirements.txt` is the pinned lock generated from it with `pip-compile`.

---

## Code map

Which files own which process (`src/intel_pipeline/` unless noted):

**Orchestration**
- `core/pipeline.py` — spins up all threads, the enrich worker, dedup + gating,
  and wires every stage together. The spine of the system.
- `config.py` — every setting, env-driven with defaults.

**Gather** (feeds → `discovered` URLs)
- `core/feeds.py` — polls & parses RSS/Atom feeds.
- `http/reddit.py` — Reddit `.rss` fetch + external-link resolution.

**Fetch & anti-bot** (used by enrich)
- `http/client.py` — curl_cffi HTTP client (Chrome TLS impersonation) + typed errors.
- `http/browser.py` — Patchright headless-Chromium fallback for challenges / JS pages.
- `http/rate_limit.py` — per-domain request spacing.
- `http/robots.py` — robots.txt fetch/cache/compliance (Protego).
- `core/articles.py` — main-content + publish-date extraction (trafilatura/htmldate).

**Analysis** (per-article, during enrich)
- `analysis/relevance.py` — structural filter (path rules, robots, min length).
- `analysis/ai_labeler.py` — one OpenRouter call → topics + sectors + countries
  + actors + confidence (never sees IOCs; failures park the article `pending`).
- `analysis/taxonomy.py` — label vocabularies, `canonicalize_actors()` (AI-named
  actors → MITRE names), and evidence-snippet lookup.
- `analysis/mitre_loader.py` — ATT&CK bundle → actor names/aliases.
- `analysis/indicators.py` — iocsearcher IOC extraction, confidence, defang-gating.
- `analysis/allowlists.py` — benign IP/domain/version filters.
- `analysis/links.py` — outbound-link extraction (cited-source discovery).
- `utils.py` — SimHash near-dup, hashing, digest detection, URL helpers.

**Periodic jobs**
- `collectors/feeds.py` — structured-feed collectors (CISA KEV, abuse.ch, Spamhaus).
- `collectors/worker.py` — runs collectors, upserts feed indicators.
- `enrichment/cve.py` — EPSS + KEV + NVD CVSS enrichment.
- `analysis/incidents.py` — union-find incident clustering (+ AI descriptions).

**Export**
- `stix_export.py` — article → STIX 2.1 bundle (deterministic ids).
- `export/{file_exporter,opencti_exporter,worker}.py` — sinks + export worker.

**Storage & serving**
- `db/queries.py` — schema (`init_db`, incl. in-place migrations) and the
  pipeline's SQL.
- `db/web_queries.py` — the read/admin queries behind the REST API.
- `web/server.py` — FastAPI REST API (pooled connections) + serves the SPA
  from `ui/dist`.

**Frontend** (`ui/src/`)
- `api.js` — `useApi` hook and request helpers every view uses.
- `App.jsx` + `components/` — dashboard views: `FeedView`, `CvesView`,
  `FeedsView`, `IncidentsView`, `ArticleDetail`, `SourcesView`, `OpsView`.

**Resources** (`Resources/`) — the feed list (`working_sources.txt`), the IOC
allowlist (`allowlist_domains.txt`), and terms kept out of evidence-snippet
lookup (`ambiguous_aliases.txt`, `ambiguous_sector_keywords.txt`).

**Scripts** (`scripts/`) — `backfill_ai_labels.py` (resumable AI re-label of
existing articles; needs `OPENROUTER_API_KEY`).
Under Docker run it in the web container, e.g.
`docker compose exec web python scripts/backfill_ai_labels.py --resume`.

**Dev tooling** (repo root)
- `Dockerfile` — multi-stage: Node 22 builds the UI, Python 3.12 runs API +
  pipeline (includes Patchright Chromium).
- `docker-compose.yaml` — Postgres + web, with persistent `postgres` and
  `data/` volumes.
- `docker-compose.dev.yaml` — dev overlay: bind-mounted `src/`, `Resources/`,
  `scripts/` with uvicorn `--reload`, plus a Vite container on :5173.
- `Makefile` — `up` / `dev` / `down` / `logs` / `psql` / `reset-db`.
- `.python-version`, `.nvmrc` — Python 3.12 / Node 22 for native setups.
