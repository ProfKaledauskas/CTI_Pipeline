"""Queries behind the REST API (``web/server.py``): article search and
detail, source management and dashboard aggregates.

Rows come back JSON-ready: label/indicator blobs are decoded by Postgres
(JSONB) and exposed without their ``_json`` suffix, with empty defaults.
"""

import json
from collections import Counter
from datetime import date

import psycopg

# Decoded label/indicator blobs as the UI expects them (empty defaults).
_ARTICLE_BLOBS = """
    COALESCE(a.indicators_json, '{}'::jsonb) AS indicators,
    COALESCE(a.categories_json,
             '{"countries": [], "sectors": [], "groups": []}'::jsonb)
        AS categories,
    COALESCE(a.topics_json, '[]'::jsonb) AS topics"""

# Feed order "relevance": articles carrying more labels and IOCs first.
_RELEVANCE_ORDER = """
    (COALESCE(jsonb_array_length(a.categories_json -> 'countries'), 0)
     + COALESCE(jsonb_array_length(a.categories_json -> 'sectors'), 0)
     + COALESCE(jsonb_array_length(a.categories_json -> 'groups'), 0)
     + COALESCE(jsonb_array_length(a.indicators_json -> 'cves'), 0)
     + COALESCE(jsonb_array_length(a.indicators_json -> 'ips'), 0)
     + COALESCE(jsonb_array_length(a.indicators_json -> 'hashes'), 0)
    ) DESC,
    COALESCE(a.published_at, a.first_seen_at) DESC NULLS LAST, a.id DESC"""

_ARTICLE_ORDERS = {
    "recent": "a.first_seen_at DESC NULLS LAST, a.id DESC",
    "pubdate": "COALESCE(a.published_at, a.first_seen_at) DESC NULLS LAST,"
    " a.id DESC",
}


def source_exists(conn: psycopg.Connection, source_id: int) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM sources WHERE id = %s", (source_id,))
        return cur.fetchone() is not None


def list_sources_with_stats(conn: psycopg.Connection) -> list[dict]:
    """Every source with per-status article counts and feed health."""
    with conn.cursor() as cur:
        cur.execute("""
            SELECT
                s.id, s.name, s.domain, s.base_url, s.priority,
                COUNT(a.id) AS article_count,
                COUNT(a.id) FILTER (WHERE a.status = 'enriched')
                    AS enriched_count,
                COUNT(a.id) FILTER (WHERE a.status = 'discovered')
                    AS discovered_count,
                COUNT(a.id) FILTER (WHERE a.status = 'error') AS error_count,
                COUNT(a.id) FILTER (WHERE a.status = 'filtered')
                    AS filtered_count,
                COUNT(a.id) FILTER (WHERE a.status = 'outdated')
                    AS outdated_count,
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
        """)
        return cur.fetchall()


def _article_filters(
    *,
    q: str | None = None,
    status: str | None = None,
    source_id: int | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    country: str | None = None,
    sector: str | None = None,
    group: str | None = None,
    topic: str | None = None,
) -> tuple[str, list]:
    """WHERE clause + params for the feed filters (empty when unfiltered)."""
    conditions: list[str] = []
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
    # Whole-column containment so the GIN indexes apply.
    for key, value in (
        ("countries", country),
        ("sectors", sector),
        ("groups", group),
    ):
        if value and value.strip():
            conditions.append("a.categories_json @> %s::jsonb")
            params.append(json.dumps({key: [value.strip()]}))
    if topic and topic.strip():
        conditions.append("a.topics_json @> %s::jsonb")
        params.append(json.dumps([topic.strip()]))

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    return where, params


def search_articles(
    conn: psycopg.Connection,
    *,
    sort: str | None,
    limit: int,
    offset: int,
    **filters,
) -> dict:
    """One page of the feed: ``{"total", "rows"}``. ``filters`` are the
    keyword arguments of :func:`_article_filters`; ``sort`` is "recent",
    "pubdate", or anything else for relevance."""
    where, params = _article_filters(**filters)
    order_by = _ARTICLE_ORDERS.get(sort or "", _RELEVANCE_ORDER)
    with conn.cursor() as cur:
        cur.execute(
            f"SELECT COUNT(*) AS total FROM articles a {where}", params
        )
        total = cur.fetchone()["total"]
        cur.execute(
            f"""
            SELECT a.id, a.url, a.canonical_url, a.title, a.summary,
                   a.ai_summary, a.published_at, a.status,
                   a.categories_reviewed, a.first_seen_at, a.fetched_at,
                   {_ARTICLE_BLOBS},
                   s.name AS source_name, s.domain AS source_domain
            FROM articles a
            LEFT JOIN sources s ON s.id = a.source_id
            {where}
            ORDER BY {order_by}
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        )
        rows = cur.fetchall()
    return {"total": total, "rows": rows}


def get_article_detail(
    conn: psycopg.Connection, article_id: int
) -> dict | None:
    """Every article column plus decoded blobs and source name. A duplicate
    (whose own text was dropped) borrows its canonical article's text and is
    flagged ``_text_from_canonical``."""
    with conn.cursor() as cur:
        cur.execute(
            f"""
            SELECT a.*,
                   {_ARTICLE_BLOBS},
                   COALESCE(a.outbound_links_json::jsonb, '[]'::jsonb)
                       AS outbound_links,
                   a.discovered_via_json::jsonb AS discovered_via,
                   a.discovery_sources_json::jsonb AS discovery_sources,
                   (a.categories_json IS NOT NULL) AS categories_processed,
                   s.name AS source_name, s.domain AS source_domain
            FROM articles a
            LEFT JOIN sources s ON s.id = a.source_id
            WHERE a.id = %s
            """,
            (article_id,),
        )
        article = cur.fetchone()
        if article is None:
            return None
        for raw in (
            "indicators_json",
            "categories_json",
            "topics_json",
            "outbound_links_json",
            "discovered_via_json",
            "discovery_sources_json",
        ):
            del article[raw]

        if article["canonical_id"] and not article["article_text"]:
            cur.execute(
                "SELECT article_text FROM articles WHERE id = %s",
                (article["canonical_id"],),
            )
            primary = cur.fetchone()
            if primary:
                article["article_text"] = primary["article_text"]
                article["_text_from_canonical"] = True
    return article


def get_article_connections(
    conn: psycopg.Connection, article_id: int, limit: int
) -> dict | None:
    """Related intelligence for one article, or None if it does not exist:

    * ``similar``     — articles that share a threat actor.
    * ``shared_iocs`` — articles citing one of this article's indicators.
    * ``incident``    — the incident cluster it belongs to (or None).
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT COALESCE(categories_json -> 'groups', '[]'::jsonb)
                       AS actors
            FROM articles WHERE id = %s
            """,
            (article_id,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        actors = row["actors"] if isinstance(row["actors"], list) else []

        similar: list[dict] = []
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
                  AND (a.categories_json -> 'groups') ?| %s::text[]
                ORDER BY a.published_at DESC NULLS LAST
                LIMIT %s
                """,
                (article_id, actors, limit),
            )
            similar = cur.fetchall()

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
        shared = cur.fetchall()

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
        incident = cur.fetchone()

    return {"similar": similar, "shared_iocs": shared, "incident": incident}


def register_feed_source(
    conn: psycopg.Connection,
    *,
    name: str,
    domain: str,
    base_url: str,
    feed_url: str,
) -> tuple[dict, bool, bool]:
    """Upsert a source and its feed endpoint. Returns
    ``(source_row, source_existed, endpoint_existed)``."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO sources (name, domain, base_url)
            VALUES (%s, %s, %s)
            ON CONFLICT (domain) DO UPDATE SET
                name = COALESCE(NULLIF(EXCLUDED.name, ''), sources.name),
                base_url =
                    COALESCE(NULLIF(EXCLUDED.base_url, ''), sources.base_url),
                updated_at = NOW()
            RETURNING *, (xmax <> 0) AS already_existed
            """,
            (name, domain, base_url),
        )
        source = cur.fetchone()
        source_existed = source.pop("already_existed")
        cur.execute(
            """
            INSERT INTO discovery_endpoints (source_id, endpoint_type, url)
            VALUES (%s, 'feed', %s)
            ON CONFLICT (endpoint_type, url) DO UPDATE SET
                source_id = COALESCE(
                    EXCLUDED.source_id, discovery_endpoints.source_id),
                updated_at = NOW()
            RETURNING (xmax <> 0) AS already_existed
            """,
            (source["id"], feed_url),
        )
        endpoint_existed = cur.fetchone()["already_existed"]
    conn.commit()
    return source, source_existed, endpoint_existed


def delete_source(conn: psycopg.Connection, source_id: int) -> bool:
    """Remove a source and its endpoints, keeping its articles (detached).
    False if the source does not exist."""
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE articles SET source_id = NULL WHERE source_id = %s",
            (source_id,),
        )
        cur.execute(
            "DELETE FROM discovery_endpoints WHERE source_id = %s",
            (source_id,),
        )
        cur.execute("DELETE FROM sources WHERE id = %s", (source_id,))
        deleted = cur.rowcount > 0
    conn.commit()
    return deleted


def delete_article(conn: psycopg.Connection, article_id: int) -> bool:
    with conn.cursor() as cur:
        cur.execute("DELETE FROM articles WHERE id = %s", (article_id,))
        deleted = cur.rowcount > 0
    conn.commit()
    return deleted


def select_article_ids(
    conn: psycopg.Connection,
    *,
    limit: int,
    status: str | None = None,
    topic: str | None = None,
    source_id: int | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
) -> list[int]:
    """Ids of canonical (non-duplicate) articles matching the filters, for
    a multi-article STIX export."""
    where, params = _article_filters(
        status=status,
        topic=topic,
        source_id=source_id,
        date_from=date_from,
        date_to=date_to,
    )
    where = f"{where} AND" if where else "WHERE"
    with conn.cursor() as cur:
        cur.execute(
            f"""
            SELECT a.id FROM articles a
            {where} a.canonical_id IS NULL
            ORDER BY a.id LIMIT %s
            """,
            params + [limit],
        )
        return [r["id"] for r in cur.fetchall()]


def get_dashboard_data(conn: psycopg.Connection) -> dict:
    """Aggregates for the dashboard charts: daily volume, top labels,
    sector×country co-occurrence, per-source breakdown, and a 90-day
    timeline for the ten most-cited actors."""
    with conn.cursor() as cur:
        cur.execute("""
            SELECT DATE(COALESCE(published_at, first_seen_at)) AS day,
                   COUNT(*) AS cnt
            FROM articles
            WHERE status = 'enriched'
              AND COALESCE(published_at, first_seen_at)
                  >= NOW() - INTERVAL '90 days'
            GROUP BY day ORDER BY day
        """)
        volume = cur.fetchall()

        cur.execute("""
            SELECT s.name, s.domain, COALESCE(s.name, s.domain) AS label,
                COUNT(*) FILTER (WHERE a.status = 'enriched')   AS enriched,
                COUNT(*) FILTER (WHERE a.status = 'discovered') AS discovered,
                COUNT(*) FILTER (WHERE a.status = 'error')      AS error
            FROM sources s
            LEFT JOIN articles a ON a.source_id = s.id
            GROUP BY s.id, s.name, s.domain
            ORDER BY enriched DESC
            LIMIT 15
        """)
        sources = cur.fetchall()

        cur.execute("""
            SELECT DATE(COALESCE(published_at, first_seen_at)) AS day,
                   COALESCE(published_at, first_seen_at)
                       >= NOW() - INTERVAL '90 days' AS recent,
                   categories_json AS cats
            FROM articles
            WHERE categories_json IS NOT NULL
        """)
        labeled = cur.fetchall()

    country_cnt: Counter = Counter()
    sector_cnt: Counter = Counter()
    group_cnt: Counter = Counter()
    cooccur: dict[str, Counter] = {}
    group_days: dict[str, Counter] = {}
    for row in labeled:
        cats = row["cats"] if isinstance(row["cats"], dict) else {}
        countries = cats.get("countries") or []
        sectors = cats.get("sectors") or []
        groups = cats.get("groups") or []
        country_cnt.update(countries)
        sector_cnt.update(sectors)
        group_cnt.update(groups)
        for sector in sectors:
            cooccur.setdefault(sector, Counter()).update(countries)
        if row["recent"]:
            for g in groups:
                group_days.setdefault(g, Counter())[row["day"]] += 1

    top_groups = [g for g, _ in group_cnt.most_common(10)]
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
        "cooccurrence": {
            sector: [
                {"country": c, "count": n} for c, n in cnts.most_common(10)
            ]
            for sector, cnts in cooccur.items()
        },
        "apt_timeline": [
            {
                "group": g,
                "days": {
                    d.isoformat(): n
                    for d, n in group_days.get(g, Counter()).items()
                },
            }
            for g in top_groups
        ],
    }
