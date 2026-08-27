"""
FastAPI web server for the Threat Intelligence Pipeline UI.

Run with:
    uvicorn intel_pipeline.web:app --reload
"""

import json
import logging
import threading
from collections import deque
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

import psycopg
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .. import config
from ..analysis.categories import extract_category_snippets
from ..db import get_connection
from ..db.queries import (
    get_article_for_export,
    get_article_indicators,
    get_article_rich_indicators,
    get_cited_domains,
    get_feed_summary,
    get_incident,
    get_incident_articles,
    get_indicator_articles,
    get_indicator_stats,
    list_enriched_cves,
    list_feed_indicators,
    list_incidents,
    mark_article_categorized,
    purge_discards,
    set_source_priority,
)
from ..stix_export import article_to_bundle
from ..utils import base_url_from_url, domain_from_url, normalize_url

logger = logging.getLogger(__name__)

app = FastAPI(title="Threat Intelligence Pipeline", version="1.0.0")


# ---------------------------------------------------------------------------
# Pipeline manager
# ---------------------------------------------------------------------------


def _worker_tag(thread_name: str) -> str:
    """Map a thread name to a worker category for log filtering."""
    if thread_name.startswith("enrich"):
        return "enrich"
    if thread_name.startswith("categorize"):
        return "categorize"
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

# Serve React build (ui/dist → frontend/dist), fall back to legacy frontend/
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_DIST_DIR = _REPO_ROOT / "frontend" / "dist"
_LEGACY_DIR = _REPO_ROOT / "frontend"

_SERVE_DIR = _DIST_DIR if (_DIST_DIR / "index.html").exists() else _LEGACY_DIR

app.mount(
    "/assets", StaticFiles(directory=str(_SERVE_DIR / "assets")), name="assets"
) if (_SERVE_DIR / "assets").exists() else None
app.mount("/static", StaticFiles(directory=str(_LEGACY_DIR)), name="static")


def _get_conn() -> psycopg.Connection:
    return get_connection(config.DATABASE_DSN)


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
        None, description="Pipeline stage: 'ingest', 'enrich', or omit for all"
    ),
):
    if stage is not None and stage not in ("ingest", "enrich", "categorize"):
        raise HTTPException(
            status_code=400,
            detail=(
                "stage must be 'ingest', 'enrich', 'categorize', or omitted"
            ),
        )
    if source_id is not None:
        try:
            with _get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id FROM sources WHERE id = %s", (source_id,)
                    )
                    if cur.fetchone() is None:
                        raise HTTPException(
                            status_code=404, detail="Source not found"
                        )
        except HTTPException:
            raise
        except Exception as exc:
            logger.error(
                "DB error validating source_id %s: %s", source_id, exc
            )
            raise HTTPException(status_code=500, detail="Database error")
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


@app.get("/api/sources")
def list_sources():
    """Return all sources with per-source article stats for the UI."""
    sql = """
        SELECT
            s.id,
            s.name,
            s.domain,
            s.base_url,
            s.priority,
            COUNT(a.id) AS article_count,
            COUNT(a.id) FILTER (WHERE a.status = 'enriched') AS enriched_count,
            COUNT(a.id) FILTER (WHERE a.status = 'discovered')
                AS discovered_count,
            COUNT(a.id) FILTER (WHERE a.status = 'error') AS error_count,
            COUNT(a.id) FILTER (WHERE a.status = 'filtered') AS filtered_count,
            COUNT(a.id) FILTER (WHERE a.status = 'outdated') AS outdated_count,
            MAX(a.published_at) AS latest_article_at,
            MAX(a.first_seen_at) AS last_seen_at,
            (SELECT COUNT(*) FROM discovery_endpoints de
             WHERE de.source_id = s.id) AS endpoint_count,
            (SELECT COUNT(*) FROM discovery_endpoints de
             WHERE de.source_id = s.id
               AND de.last_error IS NOT NULL) AS endpoint_error_count,
            (SELECT COUNT(*) FROM discovery_endpoints de
             WHERE de.source_id = s.id
               AND de.endpoint_type = 'feed') AS feed_count,
            (SELECT de.last_checked_at FROM discovery_endpoints de
             WHERE de.source_id = s.id AND de.endpoint_type = 'feed'
             ORDER BY de.last_checked_at DESC NULLS LAST
             LIMIT 1) AS feed_last_checked_at,
            (SELECT de.last_success_at FROM discovery_endpoints de
             WHERE de.source_id = s.id AND de.endpoint_type = 'feed'
             ORDER BY de.last_success_at DESC NULLS LAST
             LIMIT 1) AS feed_last_success_at,
            (SELECT de.last_error FROM discovery_endpoints de
             WHERE de.source_id = s.id AND de.endpoint_type = 'feed'
               AND de.last_error IS NOT NULL
             ORDER BY de.last_checked_at DESC NULLS LAST
             LIMIT 1) AS feed_last_error
        FROM sources s
        LEFT JOIN articles a ON a.source_id = s.id
        GROUP BY s.id, s.name, s.domain, s.base_url, s.priority
        ORDER BY s.priority ASC, s.name
    """
    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                rows = cur.fetchall()
    except Exception as exc:
        logger.error("DB error listing sources: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")

    result = []
    for row in rows:
        item = dict(row)
        for dt_field in (
            "latest_article_at",
            "last_seen_at",
            "feed_last_checked_at",
            "feed_last_success_at",
        ):
            if item.get(dt_field):
                item[dt_field] = item[dt_field].isoformat()
        result.append(item)
    return result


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
    country: Optional[str] = Query(
        None, description="Filter by country in categories_json"
    ),
    sector: Optional[str] = Query(
        None, description="Filter by sector in categories_json"
    ),
    group: Optional[str] = Query(
        None, description="Filter by threat group in categories_json"
    ),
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
    """Return paginated articles, optionally filtered by keyword,
    source, and date range."""
    offset = (page - 1) * page_size

    conditions = []
    params: list = []

    if status:
        conditions.append("a.status = %s")
        params.append(status)

    if source_id:
        conditions.append("a.source_id = %s")
        params.append(source_id)

    if date_from:
        conditions.append("a.published_at >= %s")
        params.append(date_from)

    if date_to:
        conditions.append("a.published_at < %s + interval '1 day'")
        params.append(date_to)

    if q and q.strip():
        kw = f"%{q.strip()}%"
        conditions.append(
            "(a.title ILIKE %s OR a.summary ILIKE %s"
            " OR a.article_text ILIKE %s)"
        )
        params.extend([kw, kw, kw])

    if country and country.strip():
        conditions.append(
            "a.categories_json::jsonb -> 'countries' @> %s::jsonb"
        )
        params.append(json.dumps([country.strip()]))

    if sector and sector.strip():
        conditions.append("a.categories_json::jsonb -> 'sectors' @> %s::jsonb")
        params.append(json.dumps([sector.strip()]))

    if group and group.strip():
        conditions.append("a.categories_json::jsonb -> 'groups' @> %s::jsonb")
        params.append(json.dumps([group.strip()]))

    if topic and topic.strip():
        conditions.append("a.topics_json::jsonb @> %s::jsonb")
        params.append(json.dumps([topic.strip()]))

    where_clause = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    count_sql = f"""
        SELECT COUNT(*) AS total
        FROM articles a
        {where_clause}
    """

    _relevance_order = (
        "("
        "COALESCE(jsonb_array_length("
        "a.categories_json::jsonb -> 'countries'), 0) +"
        "COALESCE(jsonb_array_length("
        "a.categories_json::jsonb -> 'sectors'), 0) +"
        "COALESCE(jsonb_array_length("
        "a.categories_json::jsonb -> 'groups'), 0) +"
        "COALESCE(jsonb_array_length("
        "a.indicators_json::jsonb -> 'cves'), 0) +"
        "COALESCE(jsonb_array_length("
        "a.indicators_json::jsonb -> 'ips'), 0) +"
        "COALESCE(jsonb_array_length("
        "a.indicators_json::jsonb -> 'hashes'), 0)"
        ") DESC, COALESCE(a.published_at, a.first_seen_at) DESC"
        " NULLS LAST, a.id DESC"
    )
    _order_by = {
        "recent": "a.first_seen_at DESC NULLS LAST, a.id DESC",
        "pubdate": "COALESCE(a.published_at, a.first_seen_at) DESC"
        " NULLS LAST, a.id DESC",
    }.get(sort or "", _relevance_order)

    data_sql = f"""
        SELECT
            a.id,
            a.url,
            a.canonical_url,
            a.title,
            a.summary,
            a.ai_summary,
            a.published_at,
            a.status,
            a.indicators_json,
            a.categories_json,
            a.topics_json,
            a.categories_reviewed,
            a.first_seen_at,
            a.fetched_at,
            s.name  AS source_name,
            s.domain AS source_domain
        FROM articles a
        LEFT JOIN sources s ON s.id = a.source_id
        {where_clause}
        ORDER BY {_order_by}
        LIMIT %s OFFSET %s
    """

    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(count_sql, params)
                total = cur.fetchone()["total"]

                cur.execute(data_sql, params + [page_size, offset])
                rows = cur.fetchall()
    except Exception as exc:
        logger.error("DB error listing articles: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")

    articles = []
    for row in rows:
        item = dict(row)
        for json_field, default in (
            ("indicators_json", {}),
            (
                "categories_json",
                {"countries": [], "sectors": [], "groups": []},
            ),
            ("topics_json", []),
        ):
            if item.get(json_field):
                try:
                    item[json_field.replace("_json", "")] = json.loads(
                        item[json_field]
                    )
                except (json.JSONDecodeError, TypeError):
                    item[json_field.replace("_json", "")] = default
            else:
                item[json_field.replace("_json", "")] = default
            del item[json_field]

        for dt_field in ("published_at", "first_seen_at", "fetched_at"):
            if item.get(dt_field):
                item[dt_field] = item[dt_field].isoformat()

        articles.append(item)

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "articles": articles,
    }


@app.get("/api/articles/{article_id}")
def get_article(article_id: int):
    """Return full article detail including article_text."""
    sql = """
        SELECT
            a.*,
            s.name   AS source_name,
            s.domain AS source_domain
        FROM articles a
        LEFT JOIN sources s ON s.id = a.source_id
        WHERE a.id = %s
    """

    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (article_id,))
                row = cur.fetchone()
    except Exception as exc:
        logger.error("DB error fetching article %d: %s", article_id, exc)
        raise HTTPException(status_code=500, detail="Database error")

    if not row:
        raise HTTPException(status_code=404, detail="Article not found")

    article = dict(row)

    if article.get("canonical_id") and not article.get("article_text"):
        try:
            with _get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT article_text FROM articles WHERE id = %s",
                        (article["canonical_id"],),
                    )
                    primary = cur.fetchone()
            if primary:
                article["article_text"] = primary["article_text"]
                article["_text_from_canonical"] = True
        except Exception:
            pass

    # Track whether categories have been processed (non-null in DB)
    # before clearing the raw field
    article["categories_processed"] = bool(article.get("categories_json"))

    _list_default_fields = ("outbound_links_json", "topics_json")
    for json_field in (
        "indicators_json",
        "discovered_via_json",
        "discovery_sources_json",
        "categories_json",
        "outbound_links_json",
        "topics_json",
    ):
        default = [] if json_field in _list_default_fields else {}
        if article.get(json_field):
            try:
                article[json_field.replace("_json", "")] = json.loads(
                    article[json_field]
                )
            except (json.JSONDecodeError, TypeError):
                article[json_field.replace("_json", "")] = default
        else:
            article[json_field.replace("_json", "")] = default
        article.pop(json_field, None)

    categories = article.get("categories") or {}
    if categories and (
        categories.get("countries")
        or categories.get("sectors")
        or categories.get("groups")
    ):
        article["category_snippets"] = extract_category_snippets(
            title=article.get("title"),
            summary=article.get("summary"),
            text=article.get("article_text"),
            categories=categories,
        )
    else:
        article["category_snippets"] = {
            "countries": {},
            "sectors": {},
            "groups": {},
        }

    for dt_field in (
        "published_at",
        "source_lastmod_at",
        "first_seen_at",
        "last_seen_at",
        "fetched_at",
    ):
        if article.get(dt_field):
            article[dt_field] = article[dt_field].isoformat()

    # Per-IOC records with confidence, corroboration, CVE enrichment and feed
    # provenance — the normalized indicators view the flat blob can't express.
    try:
        with _get_conn() as conn:
            article["rich_indicators"] = get_article_rich_indicators(
                conn, article_id
            )
    except Exception as exc:
        logger.warning(
            "Could not load rich indicators for article %s: %s",
            article_id,
            exc,
        )
        article["rich_indicators"] = []

    return article


@app.get("/api/articles/{article_id}/connections")
def get_article_connections(
    article_id: int,
    limit: int = Query(10, ge=1, le=50),
):
    """Related intelligence for one article — powers the detail's Connections:

    * ``similar``     — articles that share a threat actor (same campaign angle).
    * ``shared_iocs`` — articles that cite one of this article's indicators.
    * ``incident``    — the incident cluster this article belongs to (or null).
    """
    similar: list[dict] = []
    shared: list[dict] = []
    incident: dict | None = None
    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                # Actors of this article (from its AI categories).
                cur.execute(
                    "SELECT categories_json FROM articles WHERE id = %s",
                    (article_id,),
                )
                row = cur.fetchone()
                if row is None:
                    raise HTTPException(
                        status_code=404, detail="Article not found"
                    )
                actors: list[str] = []
                if row.get("categories_json"):
                    try:
                        cats = json.loads(row["categories_json"]) or {}
                        actors = cats.get("groups") or []
                    except (json.JSONDecodeError, TypeError):
                        actors = []

                # Similar: shares >=1 actor (distinct from raw IOC overlap).
                if actors:
                    cur.execute(
                        """
                        SELECT a.id, a.title,
                               COALESCE(a.canonical_url, a.url) AS url,
                               a.published_at, s.name AS source_name
                        FROM articles a
                        LEFT JOIN sources s ON s.id = a.source_id
                        WHERE a.id <> %s
                          AND a.status = 'enriched'
                          AND a.categories_json IS NOT NULL
                          AND (a.categories_json::jsonb -> 'groups')
                              ?| %s::text[]
                        ORDER BY a.published_at DESC NULLS LAST
                        LIMIT %s
                        """,
                        (article_id, actors, limit),
                    )
                    similar = [dict(r) for r in cur.fetchall()]

                # Shared IOCs: other articles citing the same indicators.
                cur.execute(
                    """
                    SELECT a.id, a.title,
                           COALESCE(a.canonical_url, a.url) AS url,
                           a.published_at, s.name AS source_name,
                           COUNT(DISTINCT ai2.indicator_id) AS shared
                    FROM article_indicators ai1
                    JOIN article_indicators ai2
                      ON ai2.indicator_id = ai1.indicator_id
                     AND ai2.article_id <> ai1.article_id
                    JOIN articles a ON a.id = ai2.article_id
                    LEFT JOIN sources s ON s.id = a.source_id
                    WHERE ai1.article_id = %s
                      AND a.status = 'enriched'
                    GROUP BY a.id, a.title, a.canonical_url, a.url,
                             a.published_at, s.name
                    ORDER BY shared DESC, a.published_at DESC NULLS LAST
                    LIMIT %s
                    """,
                    (article_id, limit),
                )
                shared = [dict(r) for r in cur.fetchall()]

                # Incident membership.
                cur.execute(
                    """
                    SELECT i.id, i.title, i.article_count, i.source_count,
                           i.first_seen_at, i.last_seen_at
                    FROM articles a
                    JOIN incidents i ON i.id = a.incident_id
                    WHERE a.id = %s
                    """,
                    (article_id,),
                )
                inc_row = cur.fetchone()
                if inc_row:
                    incident = dict(inc_row)
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(
            "DB error fetching connections for %s: %s", article_id, exc
        )
        raise HTTPException(status_code=500, detail="Database error")

    def _iso(items: list[dict]) -> list[dict]:
        for it in items:
            if it.get("published_at"):
                it["published_at"] = it["published_at"].isoformat()
        return items

    if incident:
        for f in ("first_seen_at", "last_seen_at"):
            if incident.get(f):
                incident[f] = incident[f].isoformat()

    return {
        "similar": _iso(similar),
        "shared_iocs": _iso(shared),
        "incident": incident,
    }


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
    base_url = base_url_from_url(url)
    name = (body.name or "").strip() or domain

    upsert_source_sql = """
        INSERT INTO sources (name, domain, base_url)
        VALUES (%s, %s, %s)
        ON CONFLICT (domain) DO UPDATE SET
            name = COALESCE(NULLIF(EXCLUDED.name, ''), sources.name),
            base_url =
                COALESCE(NULLIF(EXCLUDED.base_url, ''), sources.base_url),
            updated_at = NOW()
        RETURNING *, (xmax <> 0) AS already_existed
    """
    upsert_endpoint_sql = """
        INSERT INTO discovery_endpoints (source_id, endpoint_type, url)
        VALUES (%s, %s, %s)
        ON CONFLICT (endpoint_type, url) DO UPDATE SET
            source_id =
                COALESCE(EXCLUDED.source_id, discovery_endpoints.source_id),
            updated_at = NOW()
        RETURNING id, (xmax <> 0) AS already_existed
    """

    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(upsert_source_sql, (name, domain, base_url))
                source = dict(cur.fetchone())
                source_existed = source.pop("already_existed", False)
                cur.execute(upsert_endpoint_sql, (source["id"], "feed", url))
                ep_row = dict(cur.fetchone())
                endpoint_existed = ep_row.get("already_existed", False)
            conn.commit()
    except Exception as exc:
        logger.error("DB error adding source: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")

    if source_existed and endpoint_existed:
        logger.info(
            "Add source: already registered — domain=%s url=%s id=%s",
            domain,
            url,
            source["id"],
        )
    elif source_existed:
        logger.info(
            "Add source: new endpoint on existing source"
            " — domain=%s url=%s id=%s",
            domain,
            url,
            source["id"],
        )
    else:
        logger.info(
            "Add source: new source registered — domain=%s url=%s id=%s",
            domain,
            url,
            source["id"],
        )

    for dt_field in ("created_at", "updated_at", "last_sitemap_discovery_at"):
        if source.get(dt_field):
            source[dt_field] = source[dt_field].isoformat()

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
    try:
        with _get_conn() as conn:
            rows = get_cited_domains(conn, limit=limit)
    except Exception as exc:
        logger.error("DB error fetching cited domains: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")
    return rows


@app.delete("/api/sources/{source_id}", status_code=200)
def remove_source(source_id: int):
    """Remove a source and its discovery endpoints. Articles are kept."""
    check_sql = "SELECT id, name FROM sources WHERE id = %s"
    null_articles_sql = (
        "UPDATE articles SET source_id = NULL WHERE source_id = %s"
    )
    delete_endpoints_sql = (
        "DELETE FROM discovery_endpoints WHERE source_id = %s"
    )
    delete_source_sql = "DELETE FROM sources WHERE id = %s"

    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(check_sql, (source_id,))
                row = cur.fetchone()
                if not row:
                    raise HTTPException(
                        status_code=404, detail="Source not found"
                    )
                cur.execute(null_articles_sql, (source_id,))
                cur.execute(delete_endpoints_sql, (source_id,))
                cur.execute(delete_source_sql, (source_id,))
            conn.commit()
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("DB error removing source %d: %s", source_id, exc)
        raise HTTPException(status_code=500, detail="Database error")

    return {"deleted": source_id}


@app.patch("/api/sources/{source_id}/priority")
def update_source_priority(
    source_id: int, priority: int = Query(..., ge=1, le=10)
):
    """Set scan priority for a source (1 = highest, 10 = lowest)."""
    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM sources WHERE id = %s", (source_id,)
                )
                if not cur.fetchone():
                    raise HTTPException(
                        status_code=404, detail="Source not found"
                    )
            set_source_priority(conn, source_id, priority)
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(
            "DB error setting priority for source %d: %s", source_id, exc
        )
        raise HTTPException(status_code=500, detail="Database error")
    return {"source_id": source_id, "priority": priority}


@app.delete("/api/articles/{article_id}", status_code=200)
def delete_article(article_id: int):
    """Permanently delete a single article."""
    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM articles WHERE id = %s RETURNING id",
                    (article_id,),
                )
                row = cur.fetchone()
            conn.commit()
    except Exception as exc:
        logger.error("DB error deleting article %s: %s", article_id, exc)
        raise HTTPException(status_code=500, detail="Database error")
    if row is None:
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
    try:
        with _get_conn() as conn:
            result = purge_discards(conn, statuses=statuses)
    except Exception as exc:
        logger.error("DB error purging discards: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")
    return result


class CategoriesBody(BaseModel):
    countries: list[str] = []
    sectors: list[str] = []
    groups: list[str] = []


@app.patch("/api/articles/{article_id}/categories")
def patch_article_categories(article_id: int, body: CategoriesBody):
    import json

    cats = {
        "countries": body.countries,
        "sectors": body.sectors,
        "groups": body.groups,
    }
    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM articles WHERE id = %s", (article_id,)
                )
                if cur.fetchone() is None:
                    raise HTTPException(
                        status_code=404, detail="Article not found"
                    )
            mark_article_categorized(
                conn,
                article_id=article_id,
                categories_json=json.dumps(cats),
                reviewed=True,
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(
            "DB error patching categories for article %s: %s", article_id, exc
        )
        raise HTTPException(status_code=500, detail="Database error")
    return {"ok": True, "article_id": article_id, "categories": cats}


@app.get("/api/dashboard/country-timeline")
def get_country_timeline(
    countries: str = Query("", description="Comma-separated country names"),
    sector: Optional[str] = Query(None, description="Filter by sector"),
    days: int = Query(90, ge=7, le=365),
):
    import json as _json
    from collections import Counter

    selected = [c.strip() for c in countries.split(",") if c.strip()]
    if not selected:
        return {"countries": [], "days": [], "series": {}}

    with _get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT DATE(COALESCE(published_at, first_seen_at)) AS day,
                       categories_json
                FROM articles
                WHERE categories_json IS NOT NULL AND categories_json <> 'null'
                  AND COALESCE(published_at, first_seen_at)
                      >= NOW() - INTERVAL '%s days'
                ORDER BY day
            """
                % int(days)
            )
            rows = cur.fetchall()

    day_set = set()
    series: dict = {c: Counter() for c in selected}

    for row in rows:
        try:
            cats = _json.loads(row["categories_json"])
        except Exception:
            continue
        row_countries = cats.get("countries") or []
        row_sectors = cats.get("sectors") or []
        if sector and sector not in row_sectors:
            continue
        day = str(row["day"])
        day_set.add(day)
        for c in selected:
            if c in row_countries:
                series[c][day] += 1

    all_days = sorted(day_set)
    return {
        "countries": selected,
        "days": all_days,
        "series": {
            c: [series[c].get(d, 0) for d in all_days] for c in selected
        },
    }


@app.get("/api/dashboard")
def get_dashboard():
    """Aggregated data for the dashboard charts."""
    with _get_conn() as conn:
        with conn.cursor() as cur:
            # 1. Volume over time — articles per day
            #    (last 90 days, enriched only)
            cur.execute("""
                SELECT DATE(COALESCE(published_at, first_seen_at))
                       AS day, COUNT(*) AS cnt
                FROM articles
                WHERE status = 'enriched'
                  AND COALESCE(published_at, first_seen_at)
                      >= NOW() - INTERVAL '90 days'
                GROUP BY day ORDER BY day
            """)
            volume = [
                {"day": str(r["day"]), "cnt": r["cnt"]} for r in cur.fetchall()
            ]

            # 2. Top countries
            cur.execute("""
                SELECT categories_json FROM articles
                WHERE categories_json IS NOT NULL AND categories_json <> 'null'
            """)
            import json as _json
            from collections import Counter

            country_cnt: Counter = Counter()
            sector_cnt: Counter = Counter()
            group_cnt: Counter = Counter()
            cooccur: dict = {}  # sector -> country -> count

            for row in cur.fetchall():
                try:
                    cats = _json.loads(row["categories_json"])
                except Exception:
                    continue
                countries = cats.get("countries") or []
                sectors = cats.get("sectors") or []
                groups = cats.get("groups") or []
                country_cnt.update(countries)
                sector_cnt.update(sectors)
                group_cnt.update(groups)
                for sector in sectors:
                    for country in countries:
                        cooccur.setdefault(sector, Counter())[country] += 1

            # 3. Source breakdown — per source: enriched / discovered / error
            cur.execute("""
                SELECT s.name, s.domain,
                    COUNT(*) FILTER (WHERE a.status='enriched')   AS enriched,
                    COUNT(*) FILTER (WHERE a.status='discovered')
                        AS discovered,
                    COUNT(*) FILTER (WHERE a.status='error')      AS error
                FROM sources s
                LEFT JOIN articles a ON a.source_id = s.id
                GROUP BY s.id, s.name, s.domain
                ORDER BY (COUNT(*) FILTER (WHERE a.status='enriched')) DESC
                LIMIT 15
            """)
            sources = [dict(r) for r in cur.fetchall()]
            for s in sources:
                s["label"] = s["name"] or s["domain"]

            # 4. APT timeline — articles per day per group
            #    (last 90 days, top 10 groups)
            top_groups = [g for g, _ in group_cnt.most_common(10)]
            apt_timeline_rows: list = []
            if top_groups:
                cur.execute("""
                    SELECT DATE(COALESCE(published_at, first_seen_at)) AS day,
                           categories_json
                    FROM articles
                    WHERE categories_json IS NOT NULL
                      AND categories_json <> 'null'
                      AND COALESCE(published_at, first_seen_at)
                          >= NOW() - INTERVAL '90 days'
                    ORDER BY day
                """)
                apt_day_cnt: dict = {}  # group -> day -> count
                for row in cur.fetchall():
                    try:
                        cats = _json.loads(row["categories_json"])
                    except Exception:
                        continue
                    day = str(row["day"])
                    for g in cats.get("groups") or []:
                        if g in top_groups:
                            apt_day_cnt.setdefault(g, Counter())[day] += 1
                apt_timeline_rows = [
                    {"group": g, "days": dict(apt_day_cnt.get(g, {}))}
                    for g in top_groups
                ]

    # Serialise co-occurrence: sector -> [{country, count}]
    cooccur_out = {
        sector: [{"country": c, "count": n} for c, n in cnts.most_common(10)]
        for sector, cnts in cooccur.items()
    }

    return {
        "volume": volume,
        "top_countries": [
            {"name": k, "count": v} for k, v in country_cnt.most_common(20)
        ],
        "top_sectors": [
            {"name": k, "count": v} for k, v in sector_cnt.most_common(10)
        ],
        "top_groups": [
            {"name": k, "count": v} for k, v in group_cnt.most_common(20)
        ],
        "sources": sources,
        "cooccurrence": cooccur_out,
        "apt_timeline": apt_timeline_rows,
    }


@app.get("/api/taxonomy")
def get_taxonomy():
    """Return the live category taxonomy used by the UI editor."""
    from ..analysis.categories import (
        APT_GROUPS,
        COUNTRY_TERMS,
        SECTOR_KEYWORDS,
    )
    from ..analysis.topics import TOPIC_KEYS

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
    try:
        with _get_conn() as conn:
            from ..db import init_db

            init_db(conn)
    except Exception as exc:
        logger.error("DB init error: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc))
    return {"ok": True}


@app.get("/api/stats")
def get_stats():
    """Return article counts per status."""
    sql = """
        SELECT
            COUNT(*) AS total,
            COUNT(*) FILTER (WHERE status = 'enriched')   AS enriched,
            COUNT(*) FILTER (WHERE status = 'discovered') AS discovered,
            COUNT(*) FILTER (WHERE status = 'error')      AS error,
            COUNT(*) FILTER (WHERE status = 'filtered')   AS filtered,
            COUNT(*) FILTER (WHERE status = 'outdated')   AS outdated,
            COUNT(*) FILTER (WHERE categories_json iS NOT NULL) AS labeled
        FROM articles
    """
    _empty = {
        "total": 0,
        "enriched": 0,
        "discovered": 0,
        "error": 0,
        "filtered": 0,
        "outdated": 0,
        "labeled": 0,
    }
    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                row = cur.fetchone()
    except Exception as exc:
        if "does not exist" in str(exc):
            return _empty
        logger.error("DB error fetching stats: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")

    return dict(row)


# ── STIX export / structured feeds / enriched CVEs ──────────────────────────


def _build_article_bundle(conn, article_id: int):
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


def _stix_download(payload: str, filename: str) -> Response:
    return Response(
        content=payload,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/articles/{article_id}/stix")
def export_article_stix(article_id: int):
    """Build and download a STIX 2.1 bundle for one article (the file-export
    button)."""
    try:
        with _get_conn() as conn:
            bundle = _build_article_bundle(conn, article_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Article not found")
        payload = bundle.serialize(pretty=True)
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("STIX export failed for article %s: %s", article_id, exc)
        raise HTTPException(status_code=500, detail="Export failed")

    return _stix_download(payload, f"article-{article_id}-stix.json")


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
    article_ids: list[int] = []
    if ids:
        for part in ids.split(","):
            part = part.strip()
            if part.isdigit():
                article_ids.append(int(part))
        if not article_ids:
            raise HTTPException(status_code=400, detail="No valid ids")
        article_ids = article_ids[:limit]
    else:
        conditions = ["canonical_id IS NULL"]
        params: list = []
        if status:
            conditions.append("status = %s")
            params.append(status)
        if topic and topic.strip():
            conditions.append("topics_json::jsonb @> %s::jsonb")
            params.append(json.dumps([topic.strip()]))
        if source_id:
            conditions.append("source_id = %s")
            params.append(source_id)
        if date_from:
            conditions.append("published_at >= %s")
            params.append(date_from)
        if date_to:
            conditions.append("published_at < %s + interval '1 day'")
            params.append(date_to)
        where = " AND ".join(conditions)
        sql = (
            f"SELECT id FROM articles WHERE {where} "
            f"ORDER BY id LIMIT %s"
        )
        try:
            with _get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(sql, params + [limit])
                    article_ids = [r["id"] for r in cur.fetchall()]
        except Exception as exc:
            logger.error("DB error selecting STIX targets: %s", exc)
            raise HTTPException(status_code=500, detail="Database error")

    if not article_ids:
        raise HTTPException(
            status_code=404, detail="No articles match the selection"
        )

    # Merge every article's objects into one bundle, de-duplicating by STIX id.
    merged: dict = {}
    try:
        with _get_conn() as conn:
            for aid in article_ids:
                bundle = _build_article_bundle(conn, aid)
                if bundle is None:
                    continue
                for obj in bundle.objects:
                    merged.setdefault(obj.id, obj)
    except Exception as exc:
        logger.error("STIX multi-export failed: %s", exc)
        raise HTTPException(status_code=500, detail="Export failed")

    if not merged:
        raise HTTPException(status_code=404, detail="Nothing to export")

    import stix2

    bundle = stix2.Bundle(objects=list(merged.values()), allow_custom=True)
    payload = bundle.serialize(pretty=True)
    fname = f"stix-bundle-{len(article_ids)}-articles.json"
    return _stix_download(payload, fname)


@app.get("/api/feeds")
def list_feeds():
    """Summary of structured IOC feeds (CISA KEV, abuse.ch, Spamhaus, ...):
    per-feed indicator counts and freshness."""
    try:
        with _get_conn() as conn:
            rows = get_feed_summary(conn)
    except Exception as exc:
        logger.error("DB error listing feeds: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")
    out = []
    for r in rows:
        item = dict(r)
        if item.get("last_seen_at"):
            item["last_seen_at"] = item["last_seen_at"].isoformat()
        out.append(item)
    return out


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
    offset = (page - 1) * page_size
    try:
        with _get_conn() as conn:
            result = list_feed_indicators(
                conn,
                feed_name=feed,
                ioc_type=type,
                q=q,
                limit=page_size,
                offset=offset,
            )
    except Exception as exc:
        logger.error("DB error listing feed indicators: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")

    rows = []
    for r in result["rows"]:
        item = dict(r)
        if item.get("last_seen_at"):
            item["last_seen_at"] = item["last_seen_at"].isoformat()
        if item.get("tags_json"):
            try:
                item["tags"] = json.loads(item["tags_json"])
            except (json.JSONDecodeError, TypeError):
                item["tags"] = []
        else:
            item["tags"] = []
        item.pop("tags_json", None)
        rows.append(item)
    return {
        "total": result["total"],
        "page": page,
        "page_size": page_size,
        "indicators": rows,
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
    offset = (page - 1) * page_size
    try:
        with _get_conn() as conn:
            result = list_enriched_cves(
                conn,
                q=q,
                kev_only=kev_only,
                limit=page_size,
                offset=offset,
            )
    except Exception as exc:
        logger.error("DB error listing CVEs: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")

    rows = []
    for r in result["rows"]:
        item = dict(r)
        if item.get("updated_at"):
            item["updated_at"] = item["updated_at"].isoformat()
        rows.append(item)
    return {
        "total": result["total"],
        "page": page,
        "page_size": page_size,
        "cves": rows,
    }


@app.get("/api/indicators/articles")
def indicator_articles(
    type: str = Query(..., description="IOC type, e.g. 'cve', 'ip4'"),
    value: str = Query(..., description="IOC value"),
    limit: int = Query(25, ge=1, le=100),
):
    """Articles that cite a given IOC — the drill-down behind a feed IOC or a
    CVE ('which of our articles mention this?')."""
    try:
        with _get_conn() as conn:
            rows = get_indicator_articles(conn, type, value, limit=limit)
    except Exception as exc:
        logger.error("DB error fetching indicator articles: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")
    out = []
    for r in rows:
        item = dict(r)
        if item.get("published_at"):
            item["published_at"] = item["published_at"].isoformat()
        out.append(item)
    return out


# ── Incidents (article clusters) ────────────────────────────────────────────


def _parse_incident_json(item: dict) -> dict:
    for field in ("top_actors_json", "top_cves_json", "key_iocs_json"):
        key = field.replace("_json", "")
        if item.get(field):
            try:
                item[key] = json.loads(item[field])
            except (json.JSONDecodeError, TypeError):
                item[key] = []
        else:
            item[key] = []
        item.pop(field, None)
    for dt_field in ("first_seen_at", "last_seen_at", "updated_at"):
        if item.get(dt_field):
            item[dt_field] = item[dt_field].isoformat()
    return item


@app.get("/api/incidents")
def list_incidents_endpoint(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    """Incident clusters (same event/campaign), largest first."""
    offset = (page - 1) * page_size
    try:
        with _get_conn() as conn:
            result = list_incidents(conn, limit=page_size, offset=offset)
    except Exception as exc:
        logger.error("DB error listing incidents: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")
    return {
        "total": result["total"],
        "page": page,
        "page_size": page_size,
        "incidents": [_parse_incident_json(dict(r)) for r in result["rows"]],
    }


@app.get("/api/incidents/{incident_id}")
def get_incident_endpoint(incident_id: int):
    """One incident with its member articles."""
    try:
        with _get_conn() as conn:
            incident = get_incident(conn, incident_id)
            if incident is None:
                raise HTTPException(
                    status_code=404, detail="Incident not found"
                )
            articles = get_incident_articles(conn, incident_id)
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("DB error fetching incident %s: %s", incident_id, exc)
        raise HTTPException(status_code=500, detail="Database error")

    out = _parse_incident_json(dict(incident))
    art_list = []
    for r in articles:
        a = dict(r)
        if a.get("published_at"):
            a["published_at"] = a["published_at"].isoformat()
        art_list.append(a)
    out["articles"] = art_list
    return out


# ── SPA catch-all (must be LAST so API routes match first) ──────────────────


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(str(_SERVE_DIR / "index.html"))


@app.get("/{full_path:path}", include_in_schema=False)
def spa_fallback(full_path: str):
    idx = _SERVE_DIR / "index.html"
    if idx.exists():
        return FileResponse(str(idx))
    raise HTTPException(status_code=404)
