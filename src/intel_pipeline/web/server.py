"""
FastAPI web server for the Threat Intelligence Pipeline UI.

Run with:
    uvicorn intel_pipeline.web:app --reload
"""

import json
import logging
from datetime import date
from pathlib import Path
from typing import Optional

import psycopg
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .. import config
from ..db import get_connection
from ..utils import domain_from_url, base_url_from_url, normalize_url

logger = logging.getLogger(__name__)

app = FastAPI(title="Threat Intelligence Pipeline", version="1.0.0")

# Serve static frontend files
_STATIC_DIR = Path(__file__).resolve().parent.parent.parent.parent / "frontend"
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


def _get_conn() -> psycopg.Connection:
    return get_connection(config.DATABASE_DSN)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(str(_STATIC_DIR / "index.html"))


@app.get("/api/sources")
def list_sources():
    """Return all sources with per-source article stats for the UI."""
    sql = """
        SELECT
            s.id,
            s.name,
            s.domain,
            s.base_url,
            s.last_sitemap_discovery_at,
            s.last_sitemap_discovery_error,
            COUNT(a.id)                                              AS article_count,
            COUNT(a.id) FILTER (WHERE a.status = 'enriched')        AS enriched_count,
            COUNT(a.id) FILTER (WHERE a.status = 'discovered')      AS discovered_count,
            COUNT(a.id) FILTER (WHERE a.status = 'error')           AS error_count,
            COUNT(a.id) FILTER (WHERE a.status = 'filtered')        AS filtered_count,
            COUNT(a.id) FILTER (WHERE a.status = 'outdated')        AS outdated_count,
            MAX(a.published_at)                                      AS latest_article_at,
            MAX(a.first_seen_at)                                     AS last_seen_at,
            (SELECT COUNT(*) FROM discovery_endpoints de
             WHERE de.source_id = s.id)                             AS endpoint_count,
            (SELECT COUNT(*) FROM discovery_endpoints de
             WHERE de.source_id = s.id AND de.last_error IS NOT NULL) AS endpoint_error_count
        FROM sources s
        LEFT JOIN articles a ON a.source_id = s.id
        GROUP BY s.id, s.name, s.domain, s.base_url,
                 s.last_sitemap_discovery_at, s.last_sitemap_discovery_error
        ORDER BY s.name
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
        for dt_field in ("last_sitemap_discovery_at", "latest_article_at", "last_seen_at"):
            if item.get(dt_field):
                item[dt_field] = item[dt_field].isoformat()
        result.append(item)
    return result


@app.get("/api/articles")
def list_articles(
    q: Optional[str] = Query(None, description="Keyword search"),
    status: Optional[str] = Query("enriched", description="Filter by status"),
    source_id: Optional[int] = Query(None, description="Filter by source ID"),
    date_from: Optional[date] = Query(None, description="Published on or after (YYYY-MM-DD)"),
    date_to: Optional[date] = Query(None, description="Published on or before (YYYY-MM-DD)"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """Return paginated articles, optionally filtered by keyword, source, and date range."""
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
            "(a.title ILIKE %s OR a.summary ILIKE %s OR a.article_text ILIKE %s)"
        )
        params.extend([kw, kw, kw])

    where_clause = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    count_sql = f"""
        SELECT COUNT(*) AS total
        FROM articles a
        {where_clause}
    """

    data_sql = f"""
        SELECT
            a.id,
            a.url,
            a.canonical_url,
            a.title,
            a.summary,
            a.published_at,
            a.status,
            a.indicators_json,
            a.first_seen_at,
            a.fetched_at,
            s.name  AS source_name,
            s.domain AS source_domain
        FROM articles a
        LEFT JOIN sources s ON s.id = a.source_id
        {where_clause}
        ORDER BY COALESCE(a.published_at, a.first_seen_at) DESC NULLS LAST, a.id DESC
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
        if item.get("indicators_json"):
            try:
                item["indicators"] = json.loads(item["indicators_json"])
            except (json.JSONDecodeError, TypeError):
                item["indicators"] = {}
        else:
            item["indicators"] = {}
        del item["indicators_json"]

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

    for json_field in ("indicators_json", "discovered_via_json", "discovery_sources_json"):
        if article.get(json_field):
            try:
                article[json_field.replace("_json", "")] = json.loads(article[json_field])
            except (json.JSONDecodeError, TypeError):
                article[json_field.replace("_json", "")] = {}
        else:
            article[json_field.replace("_json", "")] = {}
        del article[json_field]

    for dt_field in (
        "published_at", "source_lastmod_at", "first_seen_at",
        "last_seen_at", "fetched_at",
    ):
        if article.get(dt_field):
            article[dt_field] = article[dt_field].isoformat()

    return article


class AddSourceRequest(BaseModel):
    url: str
    name: Optional[str] = None
    source_type: str = "feed"  # "feed" or "sitemap"


@app.post("/api/sources", status_code=201)
def add_source(body: AddSourceRequest):
    """Register a new feed or sitemap-only source."""
    url = normalize_url(body.url.strip())
    if not url:
        raise HTTPException(status_code=400, detail="URL is required")

    source_type = body.source_type.strip().lower()
    if source_type not in ("feed", "sitemap"):
        raise HTTPException(status_code=400, detail="source_type must be 'feed' or 'sitemap'")

    domain = domain_from_url(url)
    base_url = base_url_from_url(url)
    name = (body.name or "").strip() or domain

    upsert_source_sql = """
        INSERT INTO sources (name, domain, base_url)
        VALUES (%s, %s, %s)
        ON CONFLICT (domain) DO UPDATE SET
            name = COALESCE(NULLIF(EXCLUDED.name, ''), sources.name),
            base_url = COALESCE(NULLIF(EXCLUDED.base_url, ''), sources.base_url),
            updated_at = NOW()
        RETURNING *
    """
    upsert_endpoint_sql = """
        INSERT INTO discovery_endpoints (source_id, endpoint_type, url)
        VALUES (%s, %s, %s)
        ON CONFLICT (endpoint_type, url) DO UPDATE SET
            source_id = COALESCE(EXCLUDED.source_id, discovery_endpoints.source_id),
            updated_at = NOW()
        RETURNING id
    """

    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(upsert_source_sql, (name, domain, base_url))
                source = dict(cur.fetchone())

                if source_type == "feed":
                    cur.execute(upsert_endpoint_sql, (source["id"], "feed", url))
                else:
                    # sitemap-only: register the base URL as source; sitemap discovery happens next pipeline run
                    pass

            conn.commit()
    except Exception as exc:
        logger.error("DB error adding source: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")

    for dt_field in ("created_at", "updated_at", "last_sitemap_discovery_at"):
        if source.get(dt_field):
            source[dt_field] = source[dt_field].isoformat()

    return {"source": source, "registered_as": source_type}


@app.delete("/api/sources/{source_id}", status_code=200)
def remove_source(source_id: int):
    """Remove a source and its discovery endpoints. Articles are kept."""
    check_sql = "SELECT id, name FROM sources WHERE id = %s"
    null_articles_sql = "UPDATE articles SET source_id = NULL WHERE source_id = %s"
    delete_endpoints_sql = "DELETE FROM discovery_endpoints WHERE source_id = %s"
    delete_source_sql = "DELETE FROM sources WHERE id = %s"

    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(check_sql, (source_id,))
                row = cur.fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail="Source not found")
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
            COUNT(*) FILTER (WHERE status = 'outdated')   AS outdated
        FROM articles
    """
    try:
        with _get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                row = cur.fetchone()
    except Exception as exc:
        logger.error("DB error fetching stats: %s", exc)
        raise HTTPException(status_code=500, detail="Database error")

    return dict(row)
