"""
FastAPI web server for the Threat Intelligence Pipeline UI.

Run with:
    uvicorn intel_pipeline.web:app --reload
"""

import json
import logging
import threading
from collections import deque
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

import psycopg
import stix2
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from pydantic import BaseModel

from .. import config
from ..analysis.taxonomy import (
    APT_GROUPS,
    COUNTRY_TERMS,
    SECTOR_KEYWORDS,
    TOPIC_KEYS,
    extract_category_snippets,
)
from ..db import (
    delete_article,
    delete_source,
    get_article_connections,
    get_article_detail,
    get_article_for_export,
    get_article_indicators,
    get_article_rich_indicators,
    get_cited_domains,
    get_counts,
    get_dashboard_data,
    get_feed_summary,
    get_incident,
    get_incident_articles,
    get_indicator_articles,
    get_indicator_stats,
    init_db,
    list_enriched_cves,
    list_feed_indicators,
    list_incidents,
    list_sources_with_stats,
    purge_discards,
    register_feed_source,
    search_articles,
    select_article_ids,
    set_article_categories,
    set_source_priority,
    source_exists,
)
from ..stix_export import article_to_bundle
from ..utils import base_url_from_url, domain_from_url, normalize_url

logger = logging.getLogger(__name__)

# One pool for all request handlers; opened with the app, closed on shutdown.
_db_pool = ConnectionPool(
    config.DATABASE_DSN,
    min_size=1,
    max_size=10,
    kwargs={"row_factory": dict_row},
    open=False,
)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    _db_pool.open()
    try:
        yield
    finally:
        # Give a running pipeline a moment to hand back its claimed articles.
        _pipeline.stop()
        _pipeline.wait(timeout=10)
        _db_pool.close()


app = FastAPI(
    title="Threat Intelligence Pipeline", version="1.0.0", lifespan=_lifespan
)


@app.exception_handler(psycopg.Error)
async def _database_error(request: Request, exc: psycopg.Error):
    logger.error(
        "DB error on %s %s: %s", request.method, request.url.path, exc
    )
    return JSONResponse(status_code=500, content={"detail": "Database error"})


def _db():
    """A pooled connection; commits on success, rolls back on error."""
    return _db_pool.connection()


# ---------------------------------------------------------------------------
# Pipeline manager
# ---------------------------------------------------------------------------


def _worker_tag(thread_name: str) -> str:
    """Map a thread name to a worker category for log filtering."""
    if thread_name.startswith("enrich"):
        return "enrich"
    if thread_name == "gather":
        return "gather"
    return "system"


class _WebLogHandler(logging.Handler):
    """Captures log records into a fixed-size ring buffer for the UI."""

    def __init__(self, buf: deque):
        super().__init__()
        self._buf = buf

    def emit(self, record: logging.LogRecord):
        thread_name = threading.current_thread().name
        self._buf.append(
            {
                "ts": datetime.fromtimestamp(
                    record.created, tz=timezone.utc
                ).isoformat(),
                "level": record.levelname,
                "worker": _worker_tag(thread_name),
                "thread": thread_name,
                "msg": self.format(record),
            }
        )


class PipelineManager:
    def __init__(self):
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event: threading.Event | None = None
        self._status = "idle"  # idle | running | stopping | done | error
        self._started_at: str | None = None
        self._finished_at: str | None = None
        self._error: str | None = None
        self._logs: deque = deque(maxlen=500)
        self._handler = _WebLogHandler(self._logs)
        self._handler.setFormatter(logging.Formatter("%(name)s — %(message)s"))

    def _run(
        self,
        stop_event: threading.Event,
        source_id: int | None,
        force: bool,
        stage: str | None,
    ):
        attached = []
        for name in ("intel_pipeline", "src.intel_pipeline"):
            lg = logging.getLogger(name)
            lg.addHandler(self._handler)
            lg.setLevel(logging.INFO)
            attached.append(lg)
        try:
            from ..core.pipeline import run_pipeline

            run_pipeline(
                stop_event=stop_event,
                source_id=source_id,
                force=force,
                stage=stage,
            )
            with self._lock:
                self._status = "idle"
        except Exception as exc:
            with self._lock:
                self._status = "error"
                self._error = str(exc)
            logger.exception("Pipeline run failed: %s", exc)
        finally:
            for lg in attached:
                lg.removeHandler(self._handler)
            with self._lock:
                self._finished_at = datetime.now(timezone.utc).isoformat()

    def start(
        self,
        source_id: int | None = None,
        force: bool = False,
        stage: str | None = None,
    ) -> str:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return "already_running"
            self._stop_event = threading.Event()
            self._logs.clear()
            self._status = "running"
            self._error = None
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._finished_at = None
            self._thread = threading.Thread(
                target=self._run,
                args=(self._stop_event, source_id, force, stage),
                daemon=True,
                name="pipeline",
            )
            self._thread.start()
        return "started"

    def stop(self) -> str:
        with self._lock:
            if not self._thread or not self._thread.is_alive():
                return "not_running"
            self._stop_event.set()
            self._status = "stopping"
        return "stopping"

    def wait(self, timeout: float) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)

    def status(self) -> dict:
        with self._lock:
            return {
                "status": self._status,
                "started_at": self._started_at,
                "finished_at": self._finished_at,
                "error": self._error,
            }

    def logs(self, since_index: int = 0) -> dict:
        with self._lock:
            all_logs = list(self._logs)
        return {
            "logs": all_logs[since_index:],
            "total": len(all_logs),
        }


_pipeline = PipelineManager()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

# The React build (ui/ → ui/dist, `npm run build`), served as the SPA.
_UI_DIST = Path(__file__).resolve().parents[3] / "ui" / "dist"

if (_UI_DIST / "assets").exists():
    app.mount(
        "/assets",
        StaticFiles(directory=str(_UI_DIST / "assets")),
        name="assets",
    )


# ── Pipeline control ────────────────────────────────────────────────────────


@app.post("/api/pipeline/start")
def pipeline_start(
    source_id: Optional[int] = Query(
        None, description="Restrict run to a single source"
    ),
    force: bool = Query(
        False, description="Bypass interval gates (single-source only)"
    ),
    stage: Optional[str] = Query(
        None,
        description="Pipeline stage: "
        + ", ".join(f"'{s}'" for s in config.PIPELINE_STAGES)
        + ", or omit for all",
    ),
):
    if stage is not None and stage not in config.PIPELINE_STAGES:
        raise HTTPException(
            status_code=400,
            detail="stage must be one of "
            + ", ".join(config.PIPELINE_STAGES)
            + ", or omitted",
        )
    if source_id is not None:
        with _db() as conn:
            if not source_exists(conn, source_id):
                raise HTTPException(status_code=404, detail="Source not found")
    elif force:
        raise HTTPException(status_code=400, detail="force requires source_id")

    result = _pipeline.start(source_id=source_id, force=force, stage=stage)
    if result == "already_running":
        raise HTTPException(
            status_code=409, detail="Pipeline is already running"
        )
    return {
        "result": result,
        "source_id": source_id,
        "force": force,
        "stage": stage,
    }


@app.post("/api/pipeline/stop")
def pipeline_stop():
    result = _pipeline.stop()
    if result == "not_running":
        raise HTTPException(status_code=409, detail="Pipeline is not running")
    return {"result": result}


@app.get("/api/pipeline/status")
def pipeline_status():
    return _pipeline.status()


@app.get("/api/pipeline/logs")
def pipeline_logs(since: int = Query(0, ge=0)):
    return _pipeline.logs(since_index=since)


# ── Sources ─────────────────────────────────────────────────────────────────


@app.get("/api/sources")
def list_sources():
    """Return all sources with per-source article stats for the UI."""
    with _db() as conn:
        return list_sources_with_stats(conn)


class AddSourceRequest(BaseModel):
    url: str
    name: Optional[str] = None


@app.post("/api/sources", status_code=201)
def add_source(body: AddSourceRequest):
    """Register a new feed source."""
    url = normalize_url(body.url.strip())
    if not url:
        raise HTTPException(status_code=400, detail="URL is required")

    domain = domain_from_url(url)
    with _db() as conn:
        source, source_existed, endpoint_existed = register_feed_source(
            conn,
            name=(body.name or "").strip() or domain,
            domain=domain,
            base_url=base_url_from_url(url),
            feed_url=url,
        )

    if source_existed and endpoint_existed:
        outcome = "already registered"
    elif source_existed:
        outcome = "new endpoint on existing source"
    else:
        outcome = "new source registered"
    logger.info(
        "Add source: %s — domain=%s url=%s id=%s",
        outcome,
        domain,
        url,
        source["id"],
    )

    _persist_source_to_file(url)

    return {
        "source": source,
        "registered_as": "feed",
        "already_existed": source_existed,
    }


def _persist_source_to_file(url: str) -> None:
    try:
        feed_file = config.FEED_FILE
        existing = set()
        if feed_file.exists():
            existing = {
                line.strip()
                for line in feed_file.read_text(encoding="utf-8").splitlines()
                if line.strip()
            }
        if url not in existing:
            raw = feed_file.read_bytes() if feed_file.exists() else b""
            prefix = b"\n" if raw and not raw.endswith(b"\n") else b""
            with feed_file.open("ab") as f:
                f.write(prefix + (url + "\n").encode("utf-8"))
    except Exception as exc:
        logger.warning("Could not persist source to file: %s", exc)


@app.get("/api/sources/discovered")
def list_discovered_domains(limit: int = Query(100, ge=1, le=500)):
    """Return external domains cited in enriched articles that are
    not yet tracked sources."""
    with _db() as conn:
        return get_cited_domains(conn, limit=limit)


@app.delete("/api/sources/{source_id}", status_code=200)
def remove_source(source_id: int):
    """Remove a source and its discovery endpoints. Articles are kept."""
    with _db() as conn:
        if not delete_source(conn, source_id):
            raise HTTPException(status_code=404, detail="Source not found")
    return {"deleted": source_id}


@app.patch("/api/sources/{source_id}/priority")
def update_source_priority(
    source_id: int, priority: int = Query(..., ge=1, le=10)
):
    """Set scan priority for a source (1 = highest, 10 = lowest)."""
    with _db() as conn:
        if not set_source_priority(conn, source_id, priority):
            raise HTTPException(status_code=404, detail="Source not found")
    return {"source_id": source_id, "priority": priority}


# ── Articles ────────────────────────────────────────────────────────────────


@app.get("/api/articles")
def list_articles(
    q: Optional[str] = Query(None, description="Keyword search"),
    status: Optional[str] = Query(None, description="Filter by status"),
    source_id: Optional[int] = Query(None, description="Filter by source ID"),
    date_from: Optional[date] = Query(
        None, description="Published on or after (YYYY-MM-DD)"
    ),
    date_to: Optional[date] = Query(
        None, description="Published on or before (YYYY-MM-DD)"
    ),
    country: Optional[str] = Query(None, description="Filter by country"),
    sector: Optional[str] = Query(None, description="Filter by sector"),
    group: Optional[str] = Query(None, description="Filter by threat group"),
    topic: Optional[str] = Query(
        None, description="Filter by intel topic (cyber/political/...)"
    ),
    sort: Optional[str] = Query(
        None,
        description=(
            "Sort order: 'recent' = first_seen_at DESC,"
            " 'pubdate' = published_at DESC, default = relevance"
        ),
    ),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """Return paginated articles, optionally filtered by keyword, source,
    date range, labels and topic."""
    with _db() as conn:
        result = search_articles(
            conn,
            sort=sort,
            limit=page_size,
            offset=(page - 1) * page_size,
            q=q,
            status=status,
            source_id=source_id,
            date_from=date_from,
            date_to=date_to,
            country=country,
            sector=sector,
            group=group,
            topic=topic,
        )
    return {
        "total": result["total"],
        "page": page,
        "page_size": page_size,
        "articles": result["rows"],
    }


@app.get("/api/articles/{article_id}")
def get_article(article_id: int):
    """Return full article detail including article_text, evidence snippets
    for its labels, and per-IOC provenance."""
    with _db() as conn:
        article = get_article_detail(conn, article_id)
        if article is None:
            raise HTTPException(status_code=404, detail="Article not found")
        # Per-IOC records with confidence, corroboration, CVE enrichment and
        # feed provenance — what the flat indicators blob can't express.
        article["rich_indicators"] = get_article_rich_indicators(
            conn, article_id
        )

    categories = article["categories"] or {}
    article["category_snippets"] = extract_category_snippets(
        title=article.get("title"),
        summary=article.get("summary"),
        text=article.get("article_text"),
        categories=categories,
    )
    return article


@app.get("/api/articles/{article_id}/connections")
def article_connections(
    article_id: int,
    limit: int = Query(10, ge=1, le=50),
):
    """Related intelligence for one article — powers the detail's
    Connections: similar (shared actor), shared IOCs, and its incident."""
    with _db() as conn:
        connections = get_article_connections(conn, article_id, limit)
    if connections is None:
        raise HTTPException(status_code=404, detail="Article not found")
    return connections


@app.delete("/api/articles/{article_id}", status_code=200)
def remove_article(article_id: int):
    """Permanently delete a single article."""
    with _db() as conn:
        if not delete_article(conn, article_id):
            raise HTTPException(status_code=404, detail="Article not found")
    return {"deleted": article_id}


_PURGEABLE_STATUSES = frozenset({"filtered", "error", "outdated"})


@app.post("/api/articles/purge-discards")
def purge_discards_endpoint(status: Optional[str] = Query(None)):
    """Delete filtered/error/outdated articles (?status= limits to
    one)."""
    if status is not None:
        if status not in _PURGEABLE_STATUSES:
            raise HTTPException(
                status_code=400,
                detail="status must be one of: "
                f"{', '.join(sorted(_PURGEABLE_STATUSES))}",
            )
        statuses = (status,)
    else:
        statuses = tuple(_PURGEABLE_STATUSES)
    with _db() as conn:
        return purge_discards(conn, statuses=statuses)


class CategoriesBody(BaseModel):
    countries: list[str] = []
    sectors: list[str] = []
    groups: list[str] = []


@app.patch("/api/articles/{article_id}/categories")
def patch_article_categories(article_id: int, body: CategoriesBody):
    """Replace an article's labels with an analyst's manual edit."""
    cats = body.model_dump()
    with _db() as conn:
        if not set_article_categories(
            conn, article_id=article_id, categories_json=json.dumps(cats)
        ):
            raise HTTPException(status_code=404, detail="Article not found")
    return {"ok": True, "article_id": article_id, "categories": cats}


# ── Dashboard / taxonomy / stats ────────────────────────────────────────────


@app.get("/api/dashboard")
def get_dashboard():
    """Aggregated data for the dashboard charts."""
    with _db() as conn:
        return get_dashboard_data(conn)


@app.get("/api/taxonomy")
def get_taxonomy():
    """Return the label vocabularies used by the UI category editor."""
    return {
        "groups": sorted(APT_GROUPS.keys()),
        "countries": sorted(COUNTRY_TERMS.keys()),
        "sectors": sorted(SECTOR_KEYWORDS.keys()),
        "topics": list(TOPIC_KEYS),
    }


@app.post("/api/db/init")
def db_init():
    """Create all database tables (idempotent — safe to run on an
    existing DB)."""
    with _db() as conn:
        init_db(conn)
    return {"ok": True}


@app.get("/api/stats")
def get_stats():
    """Return article counts per status (all zero before the schema
    exists)."""
    try:
        with _db() as conn:
            return get_counts(conn)
    except psycopg.errors.UndefinedTable:
        return dict.fromkeys(
            (
                "total",
                "enriched",
                "discovered",
                "pending",
                "error",
                "filtered",
                "outdated",
                "labeled",
            ),
            0,
        )


# ── STIX export ─────────────────────────────────────────────────────────────


def _build_article_bundle(conn, article_id: int) -> stix2.Bundle | None:
    """STIX 2.1 bundle for one article, or None if it doesn't exist. IOC
    confidence is boosted by cross-source corroboration, as the worker does."""
    article = get_article_for_export(conn, article_id)
    if article is None:
        return None
    records = get_article_indicators(conn, article_id)
    for rec in records:
        stats = get_indicator_stats(conn, rec["type"], rec["value"])
        extra = max(0, (stats["source_count"] if stats else 1) - 1)
        rec["confidence"] = min(100, rec["confidence"] + extra * 5)
    article["iocs"] = records
    return article_to_bundle(article)


def _stix_download(bundle: stix2.Bundle, filename: str) -> Response:
    return Response(
        content=bundle.serialize(pretty=True),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/articles/{article_id}/stix")
def export_article_stix(article_id: int):
    """Build and download a STIX 2.1 bundle for one article (the file-export
    button)."""
    with _db() as conn:
        bundle = _build_article_bundle(conn, article_id)
    if bundle is None:
        raise HTTPException(status_code=404, detail="Article not found")
    return _stix_download(bundle, f"article-{article_id}-stix.json")


@app.get("/api/stix")
def export_stix_multi(
    ids: Optional[str] = Query(
        None, description="Comma-separated article ids to bundle"
    ),
    status: Optional[str] = Query("enriched", description="Status filter"),
    topic: Optional[str] = Query(None, description="Intel topic filter"),
    source_id: Optional[int] = Query(None, description="Source filter"),
    date_from: Optional[date] = Query(None),
    date_to: Optional[date] = Query(None),
    limit: int = Query(200, ge=1, le=1000),
):
    """Export many articles as one merged STIX 2.1 bundle. Target either an
    explicit ``ids`` list or a filter (status/topic/source/date). Duplicate
    STIX objects (shared author, vulnerabilities, IOCs) are deduped by id."""
    with _db() as conn:
        if ids:
            article_ids = [
                int(part) for part in ids.split(",") if part.strip().isdigit()
            ][:limit]
            if not article_ids:
                raise HTTPException(status_code=400, detail="No valid ids")
        else:
            article_ids = select_article_ids(
                conn,
                limit=limit,
                status=status,
                topic=topic,
                source_id=source_id,
                date_from=date_from,
                date_to=date_to,
            )
        if not article_ids:
            raise HTTPException(
                status_code=404, detail="No articles match the selection"
            )

        merged: dict = {}
        for aid in article_ids:
            bundle = _build_article_bundle(conn, aid)
            if bundle is not None:
                for obj in bundle.objects:
                    merged.setdefault(obj.id, obj)

    if not merged:
        raise HTTPException(status_code=404, detail="Nothing to export")
    bundle = stix2.Bundle(objects=list(merged.values()), allow_custom=True)
    return _stix_download(
        bundle, f"stix-bundle-{len(article_ids)}-articles.json"
    )


# ── Structured feeds / enriched CVEs / indicators ───────────────────────────


@app.get("/api/feeds")
def list_feeds():
    """Summary of structured IOC feeds (CISA KEV, abuse.ch, Spamhaus, ...):
    per-feed indicator counts and freshness."""
    with _db() as conn:
        return get_feed_summary(conn)


@app.get("/api/feeds/indicators")
def list_feed_iocs(
    feed: Optional[str] = Query(None, description="Filter by feed name"),
    type: Optional[str] = Query(None, description="Filter by IOC type"),
    q: Optional[str] = Query(None, description="Substring match on value"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    """Structured-feed IOCs. ``article_count`` > 0 means the IOC is also cited
    in our own articles (corroborated)."""
    with _db() as conn:
        result = list_feed_indicators(
            conn,
            feed_name=feed,
            ioc_type=type,
            q=q,
            limit=page_size,
            offset=(page - 1) * page_size,
        )
    return {
        "total": result["total"],
        "page": page,
        "page_size": page_size,
        "indicators": result["rows"],
    }


@app.get("/api/cves")
def list_cves(
    q: Optional[str] = Query(None, description="Substring match on CVE id"),
    kev_only: bool = Query(False, description="Only CISA KEV CVEs"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    """Enriched CVEs, highest risk first (KEV, then EPSS). Each is labeled with
    how many articles mention it and whether it also came from a feed."""
    with _db() as conn:
        result = list_enriched_cves(
            conn,
            q=q,
            kev_only=kev_only,
            limit=page_size,
            offset=(page - 1) * page_size,
        )
    return {
        "total": result["total"],
        "page": page,
        "page_size": page_size,
        "cves": result["rows"],
    }


@app.get("/api/indicators/articles")
def indicator_articles(
    type: str = Query(..., description="IOC type, e.g. 'cve', 'ip4'"),
    value: str = Query(..., description="IOC value"),
    limit: int = Query(25, ge=1, le=100),
):
    """Articles that cite a given IOC — the drill-down behind a feed IOC or a
    CVE ('which of our articles mention this?')."""
    with _db() as conn:
        return get_indicator_articles(conn, type, value, limit=limit)


# ── Incidents (article clusters) ────────────────────────────────────────────


@app.get("/api/incidents")
def list_incidents_endpoint(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    """Incident clusters (same event/campaign), largest first."""
    with _db() as conn:
        result = list_incidents(
            conn, limit=page_size, offset=(page - 1) * page_size
        )
    return {
        "total": result["total"],
        "page": page,
        "page_size": page_size,
        "incidents": result["rows"],
    }


@app.get("/api/incidents/{incident_id}")
def get_incident_endpoint(incident_id: int):
    """One incident with its member articles."""
    with _db() as conn:
        incident = get_incident(conn, incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        incident["articles"] = get_incident_articles(conn, incident_id)
    return incident


# ── SPA catch-all (must be LAST so API routes match first) ──────────────────


@app.get("/{full_path:path}", include_in_schema=False)
def spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not found")
    # Top-level build files (favicon.svg, ...) as themselves; any other path
    # is a client-side route, answered with the SPA shell.
    dist = _UI_DIST.resolve()
    requested = (dist / full_path).resolve()
    if full_path and requested.is_file() and dist in requested.parents:
        return FileResponse(str(requested))
    index = _UI_DIST / "index.html"
    if not index.exists():
        raise HTTPException(
            status_code=404,
            detail="UI not built — run `npm run build` in ui/, or use the"
            " Vite dev server on :5173",
        )
    return FileResponse(str(index))
