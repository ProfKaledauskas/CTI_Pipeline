import logging
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.rows import dict_row

logger = logging.getLogger(__name__)


def get_connection(dsn: str) -> psycopg.Connection:
    return psycopg.connect(dsn, row_factory=dict_row)


def init_db(conn: psycopg.Connection) -> None:
    sql = """
    CREATE TABLE IF NOT EXISTS sources (
        id SERIAL PRIMARY KEY,
        name TEXT NOT NULL,
        domain TEXT NOT NULL UNIQUE,
        base_url TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS discovery_endpoints (
        id SERIAL PRIMARY KEY,
        source_id INTEGER REFERENCES sources(id) ON DELETE SET NULL,
        endpoint_type TEXT NOT NULL
            CHECK (endpoint_type IN ('feed', 'sitemap')),
        url TEXT NOT NULL,
        last_checked_at TIMESTAMPTZ,
        last_success_at TIMESTAMPTZ,
        last_error TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        UNIQUE(endpoint_type, url)
    );

    CREATE INDEX IF NOT EXISTS idx_discovery_endpoints_source_id
        ON discovery_endpoints(source_id);

    CREATE TABLE IF NOT EXISTS articles (
        id BIGSERIAL PRIMARY KEY,
        source_id INTEGER REFERENCES sources(id) ON DELETE RESTRICT,
        url TEXT NOT NULL UNIQUE,
        canonical_url TEXT,
        title TEXT,
        summary TEXT,
        published_at TIMESTAMPTZ,
        source_lastmod_at TIMESTAMPTZ,
        article_text TEXT,
        content_hash TEXT,
        indicators_json TEXT,
        discovered_via_json TEXT NOT NULL DEFAULT '[]',
        discovery_sources_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'discovered'
            CHECK (status IN ('discovered', 'enriched', 'error',
                              'filtered', 'outdated', 'pending')),
        error TEXT,
        first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        fetched_at TIMESTAMPTZ
    );

    CREATE INDEX IF NOT EXISTS idx_articles_source_id
        ON articles(source_id);

    CREATE INDEX IF NOT EXISTS idx_articles_status
        ON articles(status);

    CREATE INDEX IF NOT EXISTS idx_articles_published_at
        ON articles(published_at);

    ALTER TABLE sources
    ADD COLUMN IF NOT EXISTS last_sitemap_discovery_at TIMESTAMPTZ;

    ALTER TABLE sources
    ADD COLUMN IF NOT EXISTS last_sitemap_discovery_error TEXT;

    ALTER TABLE articles
    ADD COLUMN IF NOT EXISTS canonical_id BIGINT
        REFERENCES articles(id) ON DELETE SET NULL;

    -- Intelligence topics assigned at enrich time (JSON array of topic keys:
    -- cyber / political / terrorism / military). Also the relevance boundary:
    -- an article with no topic is filtered as "no intel relevance".
    ALTER TABLE articles
    ADD COLUMN IF NOT EXISTS topics_json TEXT;

    CREATE INDEX IF NOT EXISTS idx_articles_status_published_at
        ON articles(status, published_at DESC);

    CREATE INDEX IF NOT EXISTS idx_articles_content_hash
        ON articles(content_hash);

    CREATE INDEX IF NOT EXISTS idx_articles_canonical_id
        ON articles(canonical_id);

    -- Ensure status CHECK constraint includes all valid statuses
    DO $$
    BEGIN
        ALTER TABLE articles DROP CONSTRAINT IF EXISTS articles_status_check;
        ALTER TABLE articles ADD CONSTRAINT articles_status_check
            CHECK (status IN ('discovered', 'enriched', 'error',
                              'filtered', 'outdated', 'pending'));
    END$$;

    -- AI-labeling retry counter: enrich failures park the article as
    -- 'pending'; the re-label pass retries up to AI_LABEL_MAX_ATTEMPTS.
    ALTER TABLE articles
    ADD COLUMN IF NOT EXISTS label_attempts INTEGER NOT NULL DEFAULT 0;

    ALTER TABLE articles
    ADD COLUMN IF NOT EXISTS categories_json TEXT;

    ALTER TABLE articles
    ADD COLUMN IF NOT EXISTS categories_reviewed BOOLEAN
        NOT NULL DEFAULT FALSE;

    ALTER TABLE sources
    ADD COLUMN IF NOT EXISTS priority SMALLINT NOT NULL DEFAULT 5;

    ALTER TABLE articles
    ADD COLUMN IF NOT EXISTS outbound_links_json TEXT;

    ALTER TABLE articles ADD COLUMN IF NOT EXISTS opencti_status TEXT
        CHECK (opencti_status IN ('pushed', 'pending', 'duplicate', 'error'));

    ALTER TABLE articles ADD COLUMN IF NOT EXISTS opencti_report_id TEXT;

    ALTER TABLE articles ADD COLUMN IF NOT EXISTS opencti_error TEXT;

    -- SimHash bands for fuzzy near-duplicate detection (each 16 bits of the
    -- 64-bit fingerprint); band equality is the indexed candidate filter.
    ALTER TABLE articles ADD COLUMN IF NOT EXISTS simhash_b0 INTEGER;
    ALTER TABLE articles ADD COLUMN IF NOT EXISTS simhash_b1 INTEGER;
    ALTER TABLE articles ADD COLUMN IF NOT EXISTS simhash_b2 INTEGER;
    ALTER TABLE articles ADD COLUMN IF NOT EXISTS simhash_b3 INTEGER;
    CREATE INDEX IF NOT EXISTS idx_articles_simhash_b0
        ON articles(simhash_b0) WHERE simhash_b0 IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_articles_simhash_b1
        ON articles(simhash_b1) WHERE simhash_b1 IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_articles_simhash_b2
        ON articles(simhash_b2) WHERE simhash_b2 IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_articles_simhash_b3
        ON articles(simhash_b3) WHERE simhash_b3 IS NOT NULL;

    -- Normalized IOCs: one row per unique (type, value) for cross-article
    -- correlation; article_indicators links them to the articles that
    -- mention them, with per-mention defang flag and confidence.
    CREATE TABLE IF NOT EXISTS indicators (
        id BIGSERIAL PRIMARY KEY,
        ioc_type TEXT NOT NULL,
        value TEXT NOT NULL,
        first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        UNIQUE (ioc_type, value)
    );
    CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(value);
    CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(ioc_type);

    CREATE TABLE IF NOT EXISTS article_indicators (
        article_id BIGINT NOT NULL
            REFERENCES articles(id) ON DELETE CASCADE,
        indicator_id BIGINT NOT NULL
            REFERENCES indicators(id) ON DELETE CASCADE,
        source_id INTEGER REFERENCES sources(id) ON DELETE SET NULL,
        defanged BOOLEAN NOT NULL DEFAULT FALSE,
        confidence INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (article_id, indicator_id)
    );
    CREATE INDEX IF NOT EXISTS idx_article_indicators_indicator
        ON article_indicators(indicator_id);
    CREATE INDEX IF NOT EXISTS idx_article_indicators_source
        ON article_indicators(source_id);

    -- Provenance for IOCs that came from a structured threat feed (ThreatFox,
    -- CISA KEV, ...) rather than an article: carries the feed's own labels.
    CREATE TABLE IF NOT EXISTS feed_indicators (
        indicator_id BIGINT NOT NULL
            REFERENCES indicators(id) ON DELETE CASCADE,
        feed_name TEXT NOT NULL,
        malware TEXT,
        threat_type TEXT,
        confidence INTEGER NOT NULL DEFAULT 75,
        reference TEXT,
        tags_json TEXT,
        first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (indicator_id, feed_name)
    );
    CREATE INDEX IF NOT EXISTS idx_feed_indicators_feed
        ON feed_indicators(feed_name);

    -- Enrichment for CVE indicators: EPSS exploit probability, CVSS severity,
    -- and known-exploited (CISA KEV) flag. Keyed by CVE id.
    CREATE TABLE IF NOT EXISTS cve_enrichment (
        cve TEXT PRIMARY KEY,
        epss REAL,
        epss_percentile REAL,
        cvss_score REAL,
        cvss_severity TEXT,
        in_kev BOOLEAN NOT NULL DEFAULT FALSE,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    -- Incidents: clusters of articles describing the same event/campaign,
    -- formed by union-find over shared IOCs and actor+CVE overlap in a time
    -- window. Summary fields are recomputed by the clustering job.
    CREATE TABLE IF NOT EXISTS incidents (
        id BIGSERIAL PRIMARY KEY,
        article_count INTEGER NOT NULL DEFAULT 0,
        source_count INTEGER NOT NULL DEFAULT 0,
        first_seen_at TIMESTAMPTZ,
        last_seen_at TIMESTAMPTZ,
        title TEXT,
        description TEXT,
        members_hash TEXT,
        top_actors_json TEXT,
        top_cves_json TEXT,
        key_iocs_json TEXT,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE articles ADD COLUMN IF NOT EXISTS incident_id BIGINT
        REFERENCES incidents(id) ON DELETE SET NULL;
    CREATE INDEX IF NOT EXISTS idx_articles_incident
        ON articles(incident_id);

    -- AI-written one-liner summarizing the article from its full text
    -- (folded into the labeling call, so near-free). Falls back to the RSS
    -- summary in the UI when absent.
    ALTER TABLE articles ADD COLUMN IF NOT EXISTS ai_summary TEXT;
    -- Lease timestamp: an enrich worker claims a batch by stamping this, so
    -- other workers skip in-flight rows (see get_pending_articles).
    ALTER TABLE articles ADD COLUMN IF NOT EXISTS enrich_claimed_at TIMESTAMPTZ;
    -- AI incident description + the membership hash it was written for, so a
    -- periodic recompute only re-summarizes clusters whose members changed.
    ALTER TABLE incidents ADD COLUMN IF NOT EXISTS description TEXT;
    ALTER TABLE incidents ADD COLUMN IF NOT EXISTS members_hash TEXT;
    """

    with conn.cursor() as cur:
        cur.execute(sql)
    conn.commit()


def upsert_article_indicators(
    conn: psycopg.Connection,
    article_id: int,
    source_id: int | None,
    iocs,
    seen_at=None,
) -> None:
    """Upsert extracted IOCs into the normalized indicators tables.

    ``iocs`` is any iterable of records with .type/.value/.defanged/.confidence
    (duck-typed to avoid a db->analysis import).
    """
    if not iocs:
        return
    with conn.cursor() as cur:
        for ioc in iocs:
            # Guard the unique btree index (~8KB row limit); an over-long
            # value is junk anyway. Never let one bad IOC abort the batch.
            if len(ioc.value) > 1024:
                continue
            cur.execute(
                """
                INSERT INTO indicators
                    (ioc_type, value, first_seen_at, last_seen_at)
                VALUES (%s, %s, COALESCE(%s, NOW()), COALESCE(%s, NOW()))
                ON CONFLICT (ioc_type, value) DO UPDATE SET
                    first_seen_at = LEAST(
                        indicators.first_seen_at, EXCLUDED.first_seen_at),
                    last_seen_at = GREATEST(
                        indicators.last_seen_at, EXCLUDED.last_seen_at)
                RETURNING id
                """,
                (ioc.type, ioc.value, seen_at, seen_at),
            )
            indicator_id = cur.fetchone()["id"]
            cur.execute(
                """
                INSERT INTO article_indicators
                    (article_id, indicator_id, source_id, defanged, confidence)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (article_id, indicator_id) DO UPDATE SET
                    defanged = EXCLUDED.defanged,
                    confidence = EXCLUDED.confidence
                """,
                (
                    article_id,
                    indicator_id,
                    source_id,
                    bool(ioc.defanged),
                    int(ioc.confidence),
                ),
            )
    conn.commit()


def upsert_feed_indicators(
    conn: psycopg.Connection, feed_name: str, iocs
) -> int:
    """Upsert structured-feed IOCs into indicators + feed_indicators.

    ``iocs`` is any iterable of records with .type/.value and optional
    .malware/.threat_type/.confidence/.reference/.tags/.first_seen.
    Returns the number of IOCs written.
    """
    import json as _json

    written = 0
    with conn.cursor() as cur:
        for ioc in iocs:
            if not ioc.value or len(ioc.value) > 1024:
                continue
            seen = getattr(ioc, "first_seen", None)
            cur.execute(
                """
                INSERT INTO indicators
                    (ioc_type, value, first_seen_at, last_seen_at)
                VALUES (%s, %s, COALESCE(%s, NOW()), NOW())
                ON CONFLICT (ioc_type, value) DO UPDATE SET
                    first_seen_at = LEAST(
                        indicators.first_seen_at, EXCLUDED.first_seen_at),
                    last_seen_at = NOW()
                RETURNING id
                """,
                (ioc.type, ioc.value, seen),
            )
            indicator_id = cur.fetchone()["id"]
            tags = getattr(ioc, "tags", None)
            cur.execute(
                """
                INSERT INTO feed_indicators (indicator_id, feed_name, malware,
                    threat_type, confidence, reference, tags_json,
                    first_seen_at, last_seen_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, COALESCE(%s, NOW()), NOW())
                ON CONFLICT (indicator_id, feed_name) DO UPDATE SET
                    malware = EXCLUDED.malware,
                    threat_type = EXCLUDED.threat_type,
                    confidence = EXCLUDED.confidence,
                    reference = EXCLUDED.reference,
                    tags_json = EXCLUDED.tags_json,
                    last_seen_at = NOW()
                """,
                (
                    indicator_id,
                    feed_name,
                    getattr(ioc, "malware", None),
                    getattr(ioc, "threat_type", None),
                    int(getattr(ioc, "confidence", 75) or 75),
                    getattr(ioc, "reference", None),
                    _json.dumps(tags) if tags else None,
                    seen,
                ),
            )
            written += 1
    conn.commit()
    return written


def get_cves_needing_enrichment(
    conn: psycopg.Connection, max_age_days: int, limit: int
) -> list[str]:
    """Distinct CVE indicators with no/stale enrichment."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT DISTINCT i.value
            FROM indicators i
            LEFT JOIN cve_enrichment e ON e.cve = i.value
            WHERE i.ioc_type = 'cve'
              AND (
                e.cve IS NULL
                OR e.updated_at < NOW() - (%s || ' days')::interval
              )
            ORDER BY i.value
            LIMIT %s
            """,
            (str(max_age_days), limit),
        )
        return [r["value"] for r in cur.fetchall()]


def cves_in_kev(conn: psycopg.Connection, cves: list[str]) -> set[str]:
    """Subset of ``cves`` flagged known-exploited by the CISA KEV feed."""
    if not cves:
        return set()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT DISTINCT i.value
            FROM indicators i
            JOIN feed_indicators f
              ON f.indicator_id = i.id AND f.feed_name = 'cisa-kev'
            WHERE i.ioc_type = 'cve' AND i.value = ANY(%s)
            """,
            (cves,),
        )
        return {r["value"] for r in cur.fetchall()}


def upsert_cve_enrichment(
    conn: psycopg.Connection, records: list[dict]
) -> int:
    """Upsert CVE enrichment rows (keys: cve, epss, epss_percentile,
    cvss_score, cvss_severity, in_kev)."""
    if not records:
        return 0
    with conn.cursor() as cur:
        for r in records:
            cur.execute(
                """
                INSERT INTO cve_enrichment (cve, epss, epss_percentile,
                    cvss_score, cvss_severity, in_kev, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, NOW())
                ON CONFLICT (cve) DO UPDATE SET
                    epss = COALESCE(EXCLUDED.epss, cve_enrichment.epss),
                    epss_percentile = COALESCE(
                        EXCLUDED.epss_percentile,
                        cve_enrichment.epss_percentile),
                    cvss_score = COALESCE(
                        EXCLUDED.cvss_score, cve_enrichment.cvss_score),
                    cvss_severity = COALESCE(
                        EXCLUDED.cvss_severity, cve_enrichment.cvss_severity),
                    in_kev = EXCLUDED.in_kev,
                    updated_at = NOW()
                """,
                (
                    r["cve"],
                    r.get("epss"),
                    r.get("epss_percentile"),
                    r.get("cvss_score"),
                    r.get("cvss_severity"),
                    bool(r.get("in_kev")),
                ),
            )
    conn.commit()
    return len(records)


def get_cves_needing_cvss(
    conn: psycopg.Connection, limit: int
) -> list[str]:
    """CVEs we already track that still lack a CVSS score — the NVD trickle
    queue, highest-risk first (KEV, then EPSS)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT cve FROM cve_enrichment
            WHERE cvss_score IS NULL
            ORDER BY in_kev DESC, epss DESC NULLS LAST
            LIMIT %s
            """,
            (limit,),
        )
        return [r["cve"] for r in cur.fetchall()]


def update_cve_cvss(
    conn: psycopg.Connection,
    cve: str,
    cvss_score: float | None,
    cvss_severity: str | None,
) -> None:
    """Write only the CVSS columns for a CVE, leaving EPSS/KEV untouched
    (the general upsert overwrites in_kev, which CVSS-only must not)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE cve_enrichment
            SET cvss_score = %s, cvss_severity = %s, updated_at = NOW()
            WHERE cve = %s
            """,
            (cvss_score, cvss_severity, cve),
        )
    conn.commit()


def get_indicator_stats(
    conn: psycopg.Connection, ioc_type: str, value: str
) -> dict | None:
    """Correlation stats for one IOC: how many articles/sources cite it."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT i.first_seen_at, i.last_seen_at,
                   COUNT(ai.article_id)              AS article_count,
                   COUNT(DISTINCT ai.source_id)      AS source_count,
                   COALESCE(MAX(ai.confidence), 0)   AS max_confidence
            FROM indicators i
            LEFT JOIN article_indicators ai ON ai.indicator_id = i.id
            WHERE i.ioc_type = %s AND i.value = %s
            GROUP BY i.id
            """,
            (ioc_type, value),
        )
        return cur.fetchone()


def get_article_indicators(
    conn: psycopg.Connection, article_id: int
) -> list[dict]:
    """Rich IOC records for one article (type, value, defanged, confidence)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT i.ioc_type AS type, i.value, ai.defanged, ai.confidence
            FROM article_indicators ai
            JOIN indicators i ON i.id = ai.indicator_id
            WHERE ai.article_id = %s
            """,
            (article_id,),
        )
        return cur.fetchall()


def get_articles_for_export(
    conn: psycopg.Connection, limit: int
) -> list[dict]:
    """Enriched articles not yet exported (opencti_status IS NULL)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.id, a.url, a.canonical_url, a.title, a.summary,
                   a.published_at, a.indicators_json, a.categories_json,
                   s.name AS source_name
            FROM articles a
            LEFT JOIN sources s ON s.id = a.source_id
            WHERE a.status = 'enriched' AND a.opencti_status IS NULL
            ORDER BY a.id
            LIMIT %s
            """,
            (limit,),
        )
        return cur.fetchall()


def mark_article_exported(
    conn: psycopg.Connection,
    article_id: int,
    status: str,
    report_id: str | None = None,
    error: str | None = None,
) -> None:
    """Record the export outcome on the article (opencti_* columns)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE articles
            SET opencti_status = %s, opencti_report_id = %s, opencti_error = %s
            WHERE id = %s
            """,
            (status, report_id, error, article_id),
        )
    conn.commit()


def get_source_by_id(conn: psycopg.Connection, source_id: int) -> dict | None:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM sources WHERE id = %s", (source_id,))
        row = cur.fetchone()
    return row


def set_source_priority(
    conn: psycopg.Connection, source_id: int, priority: int
) -> None:
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE sources SET priority = %s, updated_at = NOW()"
            " WHERE id = %s",
            (priority, source_id),
        )
    conn.commit()


def upsert_source(
    conn: psycopg.Connection,
    *,
    domain: str,
    base_url: str,
    name: str,
) -> dict:
    query = """
    INSERT INTO sources (name, domain, base_url)
    VALUES (%s, %s, %s)
    ON CONFLICT (domain)
    DO UPDATE SET
        name = EXCLUDED.name,
        base_url = COALESCE(NULLIF(EXCLUDED.base_url, ''), sources.base_url),
        updated_at = NOW()
    RETURNING *
    """

    with conn.cursor() as cur:
        cur.execute(query, (name, domain, base_url))
        row = cur.fetchone()
    conn.commit()
    return row


def list_sources(conn: psycopg.Connection) -> list[dict]:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM sources ORDER BY domain")
        rows = cur.fetchall()
    return rows


def list_sources_due_for_sitemap_discovery(
    conn: psycopg.Connection,
    interval_seconds: int,
    source_id: int | None = None,
) -> list[dict]:
    conditions: list[str] = []
    params: list = []

    if interval_seconds > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(
            seconds=interval_seconds
        )
        conditions.append(
            "(last_sitemap_discovery_at IS NULL"
            " OR last_sitemap_discovery_at <= %s)"
        )
        params.append(cutoff)

    if source_id is not None:
        conditions.append("id = %s")
        params.append(source_id)

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    order = (
        "ORDER BY last_sitemap_discovery_at NULLS FIRST, domain"
        if interval_seconds > 0
        else "ORDER BY domain"
    )
    query = f"SELECT * FROM sources {where} {order}"

    with conn.cursor() as cur:
        cur.execute(query, params)
        rows = cur.fetchall()

    return rows


def mark_source_sitemap_discovery_success(
    conn: psycopg.Connection,
    source_id: int,
) -> None:
    query = """
    UPDATE sources
    SET last_sitemap_discovery_at = NOW(),
        last_sitemap_discovery_error = NULL,
        updated_at = NOW()
    WHERE id = %s
    """

    with conn.cursor() as cur:
        cur.execute(query, (source_id,))
    conn.commit()


def mark_source_sitemap_discovery_error(
    conn: psycopg.Connection,
    source_id: int,
    error: str,
) -> None:
    query = """
    UPDATE sources
    SET last_sitemap_discovery_at = NOW(),
        last_sitemap_discovery_error = %s,
        updated_at = NOW()
    WHERE id = %s
    """

    with conn.cursor() as cur:
        cur.execute(query, (error[:2000], source_id))
    conn.commit()


def list_endpoints_due(
    conn: psycopg.Connection,
    endpoint_type: str,
    interval_seconds: int,
    source_id: int | None = None,
) -> list[dict]:
    conditions = ["endpoint_type = %s"]
    params: list = [endpoint_type]

    if interval_seconds > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(
            seconds=interval_seconds
        )
        conditions.append("(last_checked_at IS NULL OR last_checked_at <= %s)")
        params.append(cutoff)

    if source_id is not None:
        conditions.append("source_id = %s")
        params.append(source_id)

    where = "WHERE " + " AND ".join(conditions)
    order = (
        "ORDER BY last_checked_at NULLS FIRST, id"
        if interval_seconds > 0
        else "ORDER BY id"
    )
    query = f"SELECT * FROM discovery_endpoints {where} {order}"

    with conn.cursor() as cur:
        cur.execute(query, params)
        rows = cur.fetchall()

    return rows


def mark_article_filtered(
    conn: psycopg.Connection,
    *,
    article_id: int,
    reason: str,
    title: str | None = None,
    published_at=None,
) -> None:
    query = """
    UPDATE articles
    SET fetched_at = NOW(),
        status = 'filtered',
        error = %s,
        title = COALESCE(%s, title),
        published_at = COALESCE(%s, published_at)
    WHERE id = %s AND article_text IS NULL
    """

    with conn.cursor() as cur:
        cur.execute(query, (reason[:3000], title, published_at, article_id))
    conn.commit()


def upsert_endpoint(
    conn: psycopg.Connection,
    *,
    endpoint_type: str,
    url: str,
    source_id: int | None = None,
) -> dict:
    query = """
    INSERT INTO discovery_endpoints (source_id, endpoint_type, url)
    VALUES (%s, %s, %s)
    ON CONFLICT (endpoint_type, url)
    DO UPDATE SET
        source_id =
            COALESCE(EXCLUDED.source_id, discovery_endpoints.source_id),
        updated_at = NOW()
    RETURNING *
    """

    with conn.cursor() as cur:
        cur.execute(query, (source_id, endpoint_type, url))
        row = cur.fetchone()
    conn.commit()
    return row


def list_endpoints(conn: psycopg.Connection, endpoint_type: str) -> list[dict]:
    query = """
    SELECT *
    FROM discovery_endpoints
    WHERE endpoint_type = %s
    ORDER BY id
    """

    with conn.cursor() as cur:
        cur.execute(query, (endpoint_type,))
        rows = cur.fetchall()

    return rows


def mark_endpoint_success(conn: psycopg.Connection, endpoint_id: int) -> None:
    query = """
    UPDATE discovery_endpoints
    SET last_checked_at = NOW(),
        last_success_at = NOW(),
        last_error = NULL,
        updated_at = NOW()
    WHERE id = %s
    """

    with conn.cursor() as cur:
        cur.execute(query, (endpoint_id,))
    conn.commit()


def mark_endpoint_error(
    conn: psycopg.Connection,
    endpoint_id: int,
    error: str,
) -> None:
    query = """
    UPDATE discovery_endpoints
    SET last_checked_at = NOW(),
        last_error = %s,
        updated_at = NOW()
    WHERE id = %s
    """

    with conn.cursor() as cur:
        cur.execute(query, (error[:2000], endpoint_id))
    conn.commit()


def upsert_article(
    conn: psycopg.Connection,
    *,
    source_id: int,
    url: str,
    title: str | None,
    summary: str | None,
    published_at,
    source_lastmod_at,
    discovered_via_json: str,
    discovery_sources_json: str,
) -> int:
    existing_query = """
    SELECT id,
           title,
           summary,
           published_at,
           source_lastmod_at,
           discovered_via_json,
           discovery_sources_json
    FROM articles
    WHERE url = %s
    """

    with conn.cursor() as cur:
        cur.execute(existing_query, (url,))
        existing = cur.fetchone()

    if existing:
        update_query = """
        UPDATE articles
        SET source_id = COALESCE(source_id, %s),
            title = COALESCE(title, %s),
            summary = COALESCE(summary, %s),
            published_at = COALESCE(published_at, %s),
            source_lastmod_at = COALESCE(source_lastmod_at, %s),
            discovered_via_json = %s,
            discovery_sources_json = %s,
            last_seen_at = NOW()
        WHERE id = %s
        """

        with conn.cursor() as cur:
            cur.execute(
                update_query,
                (
                    source_id,
                    title,
                    summary,
                    published_at,
                    source_lastmod_at,
                    discovered_via_json,
                    discovery_sources_json,
                    existing["id"],
                ),
            )
        conn.commit()
        return existing["id"]

    insert_query = """
    INSERT INTO articles (
        source_id,
        url,
        title,
        summary,
        published_at,
        source_lastmod_at,
        discovered_via_json,
        discovery_sources_json,
        status
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'discovered')
    RETURNING id
    """

    with conn.cursor() as cur:
        cur.execute(
            insert_query,
            (
                source_id,
                url,
                title,
                summary,
                published_at,
                source_lastmod_at,
                discovered_via_json,
                discovery_sources_json,
            ),
        )
        row = cur.fetchone()

    conn.commit()
    return row["id"]


def get_article_by_url(conn: psycopg.Connection, url: str) -> dict | None:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM articles WHERE url = %s", (url,))
        row = cur.fetchone()
    return row


def get_articles_by_urls_batch(
    conn: psycopg.Connection, urls: list[str]
) -> dict[str, dict]:
    """Return {url: article_row} for all urls that already exist in the DB."""
    if not urls:
        return {}
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, url, status, discovered_via_json,"
            " discovery_sources_json FROM articles WHERE url = ANY(%s)",
            (urls,),
        )
        rows = cur.fetchall()
    return {r["url"]: r for r in rows}


def get_pending_articles(
    conn: psycopg.Connection,
    limit: int,
    source_id: int | None = None,
    claim_lease_seconds: int = 1800,
) -> list[dict]:
    """Atomically claim and return a batch of discovered articles to enrich.

    The selected rows are stamped ``enrich_claimed_at = NOW()`` in the SAME
    statement that picks them, so concurrent enrich workers skip them for the
    lease window even though the ``SKIP LOCKED`` row lock is released the instant
    this returns (long before the slow per-article fetch finishes). Without the
    claim, the other workers re-grab rows still being processed and fetch each
    article N times. A claim older than ``claim_lease_seconds`` is treated as
    abandoned (a crashed worker) and becomes eligible again — the pipeline has
    no path that leaves a row ``discovered`` on purpose, so this only ever
    reclaims genuinely stuck work.
    """
    source_clause = "AND a.source_id = %s" if source_id is not None else ""
    limit_clause = "LIMIT %s" if limit > 0 else "LIMIT 50"
    query = f"""
    WITH picked AS (
        SELECT a.id
        FROM articles a
        LEFT JOIN sources s ON s.id = a.source_id
        WHERE a.article_text IS NULL
          AND a.status = 'discovered'
          AND (a.enrich_claimed_at IS NULL
               OR a.enrich_claimed_at < NOW() - make_interval(secs => %s))
          {source_clause}
        ORDER BY COALESCE(s.priority, 5) ASC,
                 COALESCE(a.published_at, a.first_seen_at) DESC NULLS LAST,
                 a.id DESC
        {limit_clause}
        FOR UPDATE OF a SKIP LOCKED
    )
    UPDATE articles a
    SET enrich_claimed_at = NOW()
    FROM picked
    WHERE a.id = picked.id
    RETURNING a.*
    """

    params: list = [claim_lease_seconds]
    if source_id is not None:
        params.append(source_id)
    if limit > 0:
        params.append(limit)

    with conn.cursor() as cur:
        cur.execute(query, params)
        rows = cur.fetchall()
    conn.commit()  # persist the claim so other workers see it immediately

    return rows


def mark_article_enriched(
    conn: psycopg.Connection,
    *,
    article_id: int,
    canonical_url: str | None,
    title: str | None,
    published_at,
    article_text: str,
    content_hash: str,
    indicators_json: str,
    outbound_links_json: str = "[]",
    simhash_bands: tuple[int, int, int, int] | None = None,
    topics_json: str | None = None,
    categories_json: str | None = None,
    ai_summary: str | None = None,
) -> None:
    # When categories are supplied (AI path labels topics+sectors+countries in
    # one shot), write them here and mark reviewed so the regex categorize
    # stage skips the article. Otherwise leave them for that stage.
    b0, b1, b2, b3 = simhash_bands or (None, None, None, None)
    query = """
    UPDATE articles
    SET canonical_url = COALESCE(canonical_url, %s),
        title = %s,
        published_at = COALESCE(published_at, %s),
        article_text = %s,
        content_hash = %s,
        indicators_json = %s,
        outbound_links_json = %s,
        topics_json = %s,
        categories_json = COALESCE(%s, categories_json),
        categories_reviewed = (%s::text IS NOT NULL) OR categories_reviewed,
        ai_summary = COALESCE(%s, ai_summary),
        simhash_b0 = %s, simhash_b1 = %s,
        simhash_b2 = %s, simhash_b3 = %s,
        fetched_at = NOW(),
        status = 'enriched',
        error = NULL
    WHERE id = %s AND article_text IS NULL
    """

    with conn.cursor() as cur:
        cur.execute(
            query,
            (
                canonical_url,
                title,
                published_at,
                article_text,
                content_hash,
                indicators_json,
                outbound_links_json,
                topics_json,
                categories_json,
                categories_json,
                ai_summary,
                b0,
                b1,
                b2,
                b3,
                article_id,
            ),
        )
    conn.commit()


def mark_article_pending_label(
    conn: psycopg.Connection,
    *,
    article_id: int,
    canonical_url: str | None,
    title: str | None,
    published_at,
    article_text: str,
    content_hash: str,
    indicators_json: str,
    outbound_links_json: str = "[]",
    simhash_bands: tuple[int, int, int, int] | None = None,
    error: str | None = None,
) -> None:
    """Park a fetched-but-unlabeled article as 'pending' when the AI labeler
    fails. Stores the extracted text/IOCs so the re-label pass never refetches,
    and bumps ``label_attempts``."""
    b0, b1, b2, b3 = simhash_bands or (None, None, None, None)
    query = """
    UPDATE articles
    SET canonical_url = COALESCE(canonical_url, %s),
        title = %s,
        published_at = COALESCE(published_at, %s),
        article_text = %s,
        content_hash = %s,
        indicators_json = %s,
        outbound_links_json = %s,
        simhash_b0 = %s, simhash_b1 = %s,
        simhash_b2 = %s, simhash_b3 = %s,
        fetched_at = NOW(),
        status = 'pending',
        label_attempts = label_attempts + 1,
        error = %s
    WHERE id = %s AND article_text IS NULL
    """
    with conn.cursor() as cur:
        cur.execute(
            query,
            (
                canonical_url,
                title,
                published_at,
                article_text,
                content_hash,
                indicators_json,
                outbound_links_json,
                b0,
                b1,
                b2,
                b3,
                (error or "ai labeling pending")[:3000],
                article_id,
            ),
        )
    conn.commit()


def get_pending_label_articles(
    conn: psycopg.Connection,
    limit: int,
    max_attempts: int,
) -> list[dict]:
    """Locked batch of parked articles still under the retry cap, with their
    stored text so the re-label pass can call the AI without refetching."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.id, a.title, a.summary, a.article_text, a.published_at,
                   a.label_attempts, s.domain AS source_domain
            FROM articles a
            LEFT JOIN sources s ON s.id = a.source_id
            WHERE a.status = 'pending' AND a.label_attempts < %s
            ORDER BY a.first_seen_at
            FOR UPDATE OF a SKIP LOCKED
            LIMIT %s
            """,
            (max_attempts, limit),
        )
        return [dict(r) for r in cur.fetchall()]


def apply_ai_labels(
    conn: psycopg.Connection,
    *,
    article_id: int,
    topics_json: str,
    categories_json: str,
    relevant: bool,
    ai_summary: str | None = None,
) -> None:
    """Write AI labels onto an already-stored article (re-label of a 'pending'
    article, or a backfill of an 'enriched' one). Zero topics demotes it to
    'filtered'; otherwise it is 'enriched'. Unlike the enrich-time writer this
    has no ``article_text IS NULL`` guard, since the text already exists."""
    if relevant:
        query = """
        UPDATE articles
        SET topics_json = %s,
            categories_json = %s,
            categories_reviewed = TRUE,
            ai_summary = COALESCE(%s, ai_summary),
            status = 'enriched',
            error = NULL,
            fetched_at = NOW()
        WHERE id = %s AND status IN ('pending', 'enriched', 'filtered')
        """
    else:
        query = """
        UPDATE articles
        SET topics_json = %s,
            categories_json = %s,
            categories_reviewed = TRUE,
            ai_summary = COALESCE(%s, ai_summary),
            status = 'filtered',
            error = 'no intel relevance',
            fetched_at = NOW()
        WHERE id = %s AND status IN ('pending', 'enriched', 'filtered')
        """
    with conn.cursor() as cur:
        cur.execute(
            query, (topics_json, categories_json, ai_summary, article_id)
        )
    conn.commit()


def bump_label_attempt(
    conn: psycopg.Connection, *, article_id: int, error: str | None = None
) -> None:
    """Record a failed re-label retry without changing status."""
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE articles
            SET label_attempts = label_attempts + 1,
                error = %s
            WHERE id = %s
            """,
            ((error or "ai labeling pending")[:3000], article_id),
        )
    conn.commit()


def find_near_duplicate_candidates(
    conn: psycopg.Connection,
    bands: tuple[int, int, int, int],
    exclude_article_id: int,
    limit: int = 200,
) -> list[dict]:
    """Enriched primaries sharing at least one SimHash band (candidate set for
    a Hamming-distance check)."""
    b0, b1, b2, b3 = bands
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, simhash_b0, simhash_b1, simhash_b2, simhash_b3
            FROM articles
            WHERE status = 'enriched' AND canonical_id IS NULL
              AND id <> %s
              AND (simhash_b0 = %s OR simhash_b1 = %s
                   OR simhash_b2 = %s OR simhash_b3 = %s)
            ORDER BY first_seen_at ASC
            LIMIT %s
            """,
            (exclude_article_id, b0, b1, b2, b3, limit),
        )
        return cur.fetchall()


def get_article_cve_values(
    conn: psycopg.Connection, article_id: int
) -> set[str]:
    """The CVE indicators tied to an article (for CVE-aware dedup)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT i.value
            FROM article_indicators ai
            JOIN indicators i ON i.id = ai.indicator_id
            WHERE ai.article_id = %s AND i.ioc_type = 'cve'
            """,
            (article_id,),
        )
        return {r["value"] for r in cur.fetchall()}


def find_duplicate_primary(
    conn: psycopg.Connection,
    content_hash: str,
    exclude_article_id: int,
) -> dict | None:
    """Return the oldest enriched article with the same content_hash that is
    itself a primary (canonical_id IS NULL). Returns None if no duplicate."""
    query = """
    SELECT id, url, title
    FROM articles
    WHERE content_hash = %s
      AND id != %s
      AND canonical_id IS NULL
    ORDER BY first_seen_at ASC
    LIMIT 1
    """
    with conn.cursor() as cur:
        cur.execute(query, (content_hash, exclude_article_id))
        return cur.fetchone()


def mark_article_duplicate(
    conn: psycopg.Connection,
    *,
    article_id: int,
    canonical_id: int,
) -> None:
    """Point article_id at canonical_id and clear its stored text (already
    held by the primary) to avoid storing the same content twice."""
    query = """
    UPDATE articles
    SET canonical_id = %s,
        article_text = NULL,
        status = 'enriched'
    WHERE id = %s AND article_text IS NULL
    """
    with conn.cursor() as cur:
        cur.execute(query, (canonical_id, article_id))
    conn.commit()


def mark_article_error(
    conn: psycopg.Connection,
    *,
    article_id: int,
    error: str,
) -> None:
    query = """
    UPDATE articles
    SET fetched_at = NOW(),
        status = 'error',
        error = %s
    WHERE id = %s
    """

    with conn.cursor() as cur:
        cur.execute(query, (error[:3000], article_id))
    conn.commit()


def mark_article_outdated(
    conn: psycopg.Connection,
    *,
    article_id: int,
    title: str | None = None,
    published_at=None,
) -> None:
    query = """
    UPDATE articles
    SET fetched_at = NOW(),
        status = 'outdated',
        title = COALESCE(%s, title),
        published_at = COALESCE(%s, published_at)
    WHERE id = %s AND article_text IS NULL
    """

    with conn.cursor() as cur:
        cur.execute(query, (title, published_at, article_id))
    conn.commit()


def get_counts(conn: psycopg.Connection) -> dict:
    query = """
    SELECT
        COUNT(*) AS total_articles,
        COUNT(*) FILTER (WHERE status = 'enriched') AS enriched_articles,
        COUNT(*) FILTER (WHERE status = 'error') AS error_articles,
        COUNT(*) FILTER (WHERE status = 'discovered') AS discovered_articles,
        COUNT(*) FILTER (WHERE status = 'filtered') AS filtered_articles
    FROM articles
    """

    with conn.cursor() as cur:
        cur.execute(query)
        row = cur.fetchone()
    return dict(row) if row else {}


def purge_discards(
    conn: psycopg.Connection,
    statuses: tuple[str, ...] = ("filtered", "error", "outdated"),
) -> dict[str, int]:
    placeholders = ", ".join(["%s"] * len(statuses))
    query = f"DELETE FROM articles WHERE status IN ({placeholders})"
    with conn.cursor() as cur:
        cur.execute(query, statuses)
        deleted = cur.rowcount
    conn.commit()
    return {"deleted": deleted}


def get_uncategorized_articles(
    conn: psycopg.Connection,
    limit: int,
    source_id: int | None = None,
) -> list[dict]:
    source_clause = "AND a.source_id = %s" if source_id is not None else ""
    limit_clause = "LIMIT %s" if limit > 0 else "LIMIT 50"
    query = f"""
    SELECT a.id, a.title, a.summary, a.article_text, a.canonical_id
    FROM articles a
    LEFT JOIN sources s ON s.id = a.source_id
    WHERE a.status = 'enriched'
      AND a.categories_reviewed = FALSE
      AND (a.categories_json IS NULL OR a.categories_json = 'null')
      {source_clause}
    ORDER BY COALESCE(s.priority, 5) ASC,
             COALESCE(a.published_at, a.first_seen_at) DESC NULLS LAST
    {limit_clause}
    FOR UPDATE OF a SKIP LOCKED
    """
    params: list = []
    if source_id is not None:
        params.append(source_id)
    if limit > 0:
        params.append(limit)

    with conn.cursor() as cur:
        cur.execute(query, params)
        rows = cur.fetchall()
    return rows


def get_cited_domains(
    conn: psycopg.Connection, limit: int = 100
) -> list[dict]:
    """Return external domains cited in enriched articles, ranked by
    citation count.

    Only returns domains not already registered as sources.
    """
    query = """
    WITH link_rows AS (
        SELECT jsonb_array_elements(outbound_links_json::jsonb) AS lnk
        FROM articles
        WHERE outbound_links_json IS NOT NULL
          AND outbound_links_json <> '[]'
          AND status = 'enriched'
    )
    SELECT
        lnk->>'domain'                        AS domain,
        COUNT(*)                              AS citation_count,
        MAX(lnk->>'url')                      AS example_url,
        MAX(lnk->>'anchor')                   AS example_anchor
    FROM link_rows
    WHERE lnk->>'domain' IS NOT NULL
      AND lnk->>'domain' NOT IN (SELECT domain FROM sources)
    GROUP BY lnk->>'domain'
    ORDER BY citation_count DESC
    LIMIT %s
    """
    with conn.cursor() as cur:
        cur.execute(query, (limit,))
        rows = cur.fetchall()
    return [dict(r) for r in rows]


def mark_article_categorized(
    conn: psycopg.Connection,
    *,
    article_id: int,
    categories_json: str,
    reviewed: bool = False,
) -> None:
    query = """
    UPDATE articles
    SET categories_json = %s,
        categories_reviewed = %s
    WHERE id = %s
    """
    with conn.cursor() as cur:
        cur.execute(query, (categories_json, reviewed, article_id))
    conn.commit()


# ---------------------------------------------------------------------------
# UI: per-IOC provenance, structured feeds, and enriched CVEs
# ---------------------------------------------------------------------------


def get_article_rich_indicators(
    conn: psycopg.Connection, article_id: int
) -> list[dict]:
    """Per-IOC records for one article with all provenance joined in.

    Each row carries the per-article confidence + defang flag, cross-source
    corroboration counts, CVE enrichment (EPSS/CVSS/KEV), and any structured
    feed labels. Everything keys off the shared ``indicators.id``, so a CVE
    that is article-mentioned AND feed-sourced AND EPSS/KEV-enriched surfaces
    in a single labeled, linkable row.
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                i.ioc_type AS type,
                i.value,
                ai.defanged,
                ai.confidence,
                (SELECT COUNT(*) FROM article_indicators x
                   WHERE x.indicator_id = i.id)          AS article_count,
                (SELECT COUNT(DISTINCT x.source_id)
                   FROM article_indicators x
                   WHERE x.indicator_id = i.id)          AS source_count,
                ce.epss,
                ce.epss_percentile,
                ce.cvss_score,
                ce.cvss_severity,
                ce.in_kev,
                COALESCE(
                    (SELECT json_agg(json_build_object(
                                'feed', fi.feed_name,
                                'malware', fi.malware,
                                'threat_type', fi.threat_type,
                                'reference', fi.reference))
                       FROM feed_indicators fi
                      WHERE fi.indicator_id = i.id),
                    '[]'::json)                          AS feeds
            FROM article_indicators ai
            JOIN indicators i ON i.id = ai.indicator_id
            LEFT JOIN cve_enrichment ce
                   ON i.ioc_type = 'cve' AND ce.cve = i.value
            WHERE ai.article_id = %s
            ORDER BY ai.confidence DESC, i.ioc_type, i.value
            """,
            (article_id,),
        )
        return cur.fetchall()


def get_article_for_export(
    conn: psycopg.Connection, article_id: int
) -> dict | None:
    """One article shaped for STIX export (as the batch export selects)."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.id, a.url, a.canonical_url, a.title, a.summary,
                   a.published_at, a.indicators_json, a.categories_json,
                   s.name AS source_name
            FROM articles a
            LEFT JOIN sources s ON s.id = a.source_id
            WHERE a.id = %s
            """,
            (article_id,),
        )
        return cur.fetchone()


def get_feed_summary(conn: psycopg.Connection) -> list[dict]:
    """Per-feed counts of structured-feed indicators."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT feed_name,
                   COUNT(*)          AS indicator_count,
                   MAX(last_seen_at) AS last_seen_at
            FROM feed_indicators
            GROUP BY feed_name
            ORDER BY indicator_count DESC
            """
        )
        return cur.fetchall()


def list_feed_indicators(
    conn: psycopg.Connection,
    feed_name: str | None = None,
    ioc_type: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Paginated structured-feed IOCs, each with how many of our own articles
    also cite it (article_count > 0 means the feed IOC is corroborated)."""
    conditions: list[str] = []
    params: list = []
    if feed_name:
        conditions.append("fi.feed_name = %s")
        params.append(feed_name)
    if ioc_type:
        conditions.append("i.ioc_type = %s")
        params.append(ioc_type)
    if q and q.strip():
        conditions.append("i.value ILIKE %s")
        params.append(f"%{q.strip()}%")
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    with conn.cursor() as cur:
        cur.execute(
            f"""
            SELECT COUNT(*) AS total
            FROM feed_indicators fi
            JOIN indicators i ON i.id = fi.indicator_id
            {where}
            """,
            params,
        )
        total = cur.fetchone()["total"]
        cur.execute(
            f"""
            SELECT i.ioc_type AS type, i.value, fi.feed_name, fi.malware,
                   fi.threat_type, fi.confidence, fi.reference, fi.tags_json,
                   fi.last_seen_at,
                   (SELECT COUNT(*) FROM article_indicators ai
                      WHERE ai.indicator_id = i.id)          AS article_count
            FROM feed_indicators fi
            JOIN indicators i ON i.id = fi.indicator_id
            {where}
            ORDER BY article_count DESC, fi.last_seen_at DESC
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        )
        rows = cur.fetchall()
    return {"total": total, "rows": rows}


def list_enriched_cves(
    conn: psycopg.Connection,
    q: str | None = None,
    kev_only: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Paginated enriched CVEs, highest risk first (KEV, then EPSS). Each row
    is labeled with how many of our articles mention it and whether it also
    arrived from a structured feed (e.g. CISA KEV)."""
    conditions: list[str] = []
    params: list = []
    if q and q.strip():
        conditions.append("ce.cve ILIKE %s")
        params.append(f"%{q.strip()}%")
    if kev_only:
        conditions.append("ce.in_kev = TRUE")
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    with conn.cursor() as cur:
        cur.execute(
            f"SELECT COUNT(*) AS total FROM cve_enrichment ce {where}", params
        )
        total = cur.fetchone()["total"]
        cur.execute(
            f"""
            SELECT ce.cve, ce.epss, ce.epss_percentile, ce.cvss_score,
                   ce.cvss_severity, ce.in_kev, ce.updated_at,
                   (SELECT COUNT(*) FROM article_indicators ai
                      JOIN indicators i ON i.id = ai.indicator_id
                      WHERE i.ioc_type = 'cve' AND i.value = ce.cve)
                     AS article_count,
                   EXISTS(SELECT 1 FROM feed_indicators fi
                      JOIN indicators i ON i.id = fi.indicator_id
                      WHERE i.ioc_type = 'cve' AND i.value = ce.cve)
                     AS from_feed
            FROM cve_enrichment ce
            {where}
            ORDER BY ce.in_kev DESC, ce.epss DESC NULLS LAST
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        )
        rows = cur.fetchall()
    return {"total": total, "rows": rows}


def get_indicator_articles(
    conn: psycopg.Connection,
    ioc_type: str,
    value: str,
    limit: int = 25,
) -> list[dict]:
    """Articles that cite a given IOC (its provenance / corroboration list).

    Powers the feed-IOC and CVE drill-downs: "which of our articles mention
    this indicator?"
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.id, a.title, a.url, a.published_at,
                   s.name AS source_name, ai.confidence
            FROM article_indicators ai
            JOIN indicators i ON i.id = ai.indicator_id
            JOIN articles a ON a.id = ai.article_id
            LEFT JOIN sources s ON s.id = a.source_id
            WHERE i.ioc_type = %s AND i.value = %s
            ORDER BY a.published_at DESC NULLS LAST
            LIMIT %s
            """,
            (ioc_type, value, limit),
        )
        return cur.fetchall()


# ---------------------------------------------------------------------------
# Incidents (article clusters)
# ---------------------------------------------------------------------------


def list_incidents(
    conn: psycopg.Connection, limit: int = 50, offset: int = 0
) -> dict:
    """Paginated incident clusters, largest (most articles) first."""
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS total FROM incidents")
        total = cur.fetchone()["total"]
        cur.execute(
            """
            SELECT id, article_count, source_count, first_seen_at,
                   last_seen_at, title, description, top_actors_json,
                   top_cves_json, key_iocs_json
            FROM incidents
            ORDER BY article_count DESC, last_seen_at DESC NULLS LAST
            LIMIT %s OFFSET %s
            """,
            (limit, offset),
        )
        rows = cur.fetchall()
    return {"total": total, "rows": rows}


def get_incident(conn: psycopg.Connection, incident_id: int) -> dict | None:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, article_count, source_count, first_seen_at,
                   last_seen_at, title, description, top_actors_json,
                   top_cves_json, key_iocs_json, updated_at
            FROM incidents WHERE id = %s
            """,
            (incident_id,),
        )
        return cur.fetchone()


def get_incident_articles(
    conn: psycopg.Connection, incident_id: int
) -> list[dict]:
    """Articles belonging to one incident, newest first."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.id, a.title, a.url, a.canonical_url, a.published_at,
                   a.status, s.name AS source_name
            FROM articles a
            LEFT JOIN sources s ON s.id = a.source_id
            WHERE a.incident_id = %s
            ORDER BY a.published_at DESC NULLS LAST, a.id DESC
            """,
            (incident_id,),
        )
        return cur.fetchall()
