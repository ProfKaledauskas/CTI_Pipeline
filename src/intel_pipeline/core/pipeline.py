from collections import Counter
from datetime import datetime, timezone
import logging
import threading
import time

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

MIN_ARTICLE_DATE = datetime(2025, 1, 1, tzinfo=timezone.utc)
_TERMINAL_STATUSES = frozenset({"enriched", "filtered", "outdated"})

from .articles import extract_article
from .feeds import parse_feed
from .sitemaps import discover_sitemap_endpoints, iter_sitemap_urls
from ..analysis import article_filter_reason, sitemap_filter_reason, extract_indicators
from ..analysis.categories import extract_categories
from ..analysis.cyber_gate import is_cyber_relevant
from ..config import (
    CATEGORIZE_LIMIT_PER_RUN,
    DATABASE_DSN,
    ENRICH_LIMIT_PER_RUN,
    FEED_FETCH_INTERVAL_SECONDS,
    FEED_FILE,
    IMPERSONATE,
    MAX_PLAINTEXT_URLS_PER_SITEMAP,
    MAX_SITEMAP_URLS_PER_SOURCE,
    MIN_ARTICLE_LENGTH,
    MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN,
    REQUEST_TIMEOUT,
    SITEMAP_DISCOVERY_INTERVAL_SECONDS,
    SITEMAP_FETCH_INTERVAL_SECONDS,
    SITEMAP_SOURCE_FILE,
)
from ..db import (
    find_duplicate_primary,
    get_articles_by_urls_batch,
    get_counts,
    get_connection,
    get_pending_articles,
    get_source_by_id,
    init_db,
    list_endpoints_due,
    list_sources_due_for_sitemap_discovery,
    mark_article_categorized,
    mark_article_duplicate,
    mark_article_enriched,
    mark_article_error,
    mark_article_outdated,
    mark_article_filtered,
    get_uncategorized_articles,
    mark_endpoint_error,
    mark_endpoint_success,
    mark_source_sitemap_discovery_error,
    mark_source_sitemap_discovery_success,
    upsert_article,
    upsert_endpoint,
    upsert_source,
)
from ..http import HttpClient, RobotsCache
from ..utils import (
    base_url_from_url,
    domain_from_url,
    is_probably_content_url,
    json_dump,
    json_load_list,
    load_nonempty_lines,
    normalize_url,
    sha256_text,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Worker counts — tunable via env if needed later
# ---------------------------------------------------------------------------
import os
ENRICH_WORKERS = int(os.getenv("INTEL_ENRICH_WORKERS", "4"))
CATEGORIZE_WORKERS = int(os.getenv("INTEL_CATEGORIZE_WORKERS", "2"))

# ---------------------------------------------------------------------------
# Helpers (unchanged from original)
# ---------------------------------------------------------------------------

def _is_same_source_domain(url: str, source_domain: str | None) -> bool:
    if not source_domain:
        return False
    candidate_domain = domain_from_url(url)
    return (
        candidate_domain == source_domain
        or candidate_domain.endswith(f".{source_domain}")
    )


def _merge_json_list(existing_json: str | None, new_value: str) -> str:
    values = set(json_load_list(existing_json))
    values.add(new_value)
    return json_dump(sorted(values))


def _ensure_source(conn, url: str, name: str | None = None) -> dict:
    domain = domain_from_url(url)
    base_url = base_url_from_url(url)
    source_name = name or domain
    return upsert_source(conn, domain=domain, base_url=base_url, name=source_name)


def _choose_feed_source_url(endpoint_url: str, parsed) -> str:
    endpoint_domain = domain_from_url(endpoint_url)
    parsed_site_url = normalize_url(parsed.site_url or "")
    parsed_site_domain = domain_from_url(parsed_site_url) if parsed_site_url else ""

    item_domains = Counter(
        domain_from_url(item.url) for item in parsed.items if item.url
    )

    if parsed_site_url and (
        parsed_site_domain == endpoint_domain
        or parsed_site_domain in item_domains
    ):
        return parsed_site_url

    if parsed_site_url:
        logger.warning(
            "Ignoring off-domain feed site_url: feed=%s site_url=%s",
            endpoint_url,
            parsed_site_url,
        )

    if item_domains:
        best_domain, _ = item_domains.most_common(1)[0]
        return f"https://{best_domain}"

    return base_url_from_url(endpoint_url)


# ---------------------------------------------------------------------------
# Ingest helpers
# ---------------------------------------------------------------------------

def register_feed_endpoints(conn) -> None:
    if not FEED_FILE.exists():
        raise FileNotFoundError(f"Feed file not found: {FEED_FILE}")

    feed_urls = [normalize_url(item) for item in load_nonempty_lines(FEED_FILE)]
    count = 0

    for feed_url in feed_urls:
        if not feed_url:
            continue
        upsert_endpoint(conn, endpoint_type="feed", url=feed_url, source_id=None)
        count += 1

    logger.info("Registered %s feed endpoints", count)


def register_sitemap_sources(conn) -> None:
    if not SITEMAP_SOURCE_FILE.exists():
        logger.warning("Sitemap source file not found: %s", SITEMAP_SOURCE_FILE)
        return

    site_urls = [normalize_url(item) for item in load_nonempty_lines(SITEMAP_SOURCE_FILE)]
    count = 0

    for site_url in site_urls:
        if not site_url:
            continue
        _ensure_source(conn, url=site_url)
        count += 1

    logger.info("Registered %s sitemap-only sources", count)


def ingest_feeds(conn, http_client: HttpClient, stop_event=None, source_id: int | None = None, force: bool = False) -> None:
    interval = 0 if force else FEED_FETCH_INTERVAL_SECONDS
    endpoints = list_endpoints_due(conn, "feed", interval, source_id=source_id)
    logger.info("Due feed endpoints: %s", len(endpoints))

    for endpoint in endpoints:
        if stop_event and stop_event.is_set():
            logger.info("Stop requested — aborting feed ingestion")
            return
        logger.info("Fetching feed: %s", endpoint["url"])

        try:
            content = http_client.get_bytes(endpoint["url"])
            parsed = parse_feed(content)

            source_url = _choose_feed_source_url(endpoint["url"], parsed)
            source = _ensure_source(
                conn,
                url=source_url,
                name=parsed.site_title or domain_from_url(source_url),
            )
            endpoint_source_id = source["id"]
            source_domain = source["domain"]

            upsert_endpoint(
                conn,
                endpoint_type="feed",
                url=endpoint["url"],
                source_id=endpoint_source_id,
            )

            saved = 0
            skipped_irrelevant = 0

            candidate_items = []
            for item in parsed.items:
                if not _is_same_source_domain(item.url, source_domain):
                    logger.warning(
                        "Skipping off-domain feed item: feed=%s item=%s",
                        endpoint["url"],
                        item.url,
                    )
                    continue
                filter_reason = article_filter_reason(
                    item.url, item.title, item.summary, source_domain,
                )
                if filter_reason:
                    skipped_irrelevant += 1
                    continue
                if item.published_at and item.published_at < MIN_ARTICLE_DATE:
                    skipped_irrelevant += 1
                    logger.debug("Skipping old feed item: %s (%s)", item.url, item.published_at.date())
                    continue
                if item.title and item.summary:
                    if not is_cyber_relevant(f"{item.title} {item.summary}", source_domain):
                        skipped_irrelevant += 1
                        logger.debug("Early cyber gate drop: %s", item.url)
                        continue
                candidate_items.append(item)

            existing_map = get_articles_by_urls_batch(conn, [i.url for i in candidate_items])

            for item in candidate_items:
                existing = existing_map.get(item.url)
                if existing and existing["status"] in _TERMINAL_STATUSES:
                    skipped_irrelevant += 1
                    continue
                discovered_via_json = _merge_json_list(
                    existing["discovered_via_json"] if existing else None, "feed",
                )
                discovery_sources_json = _merge_json_list(
                    existing["discovery_sources_json"] if existing else None,
                    endpoint["url"],
                )
                upsert_article(
                    conn,
                    source_id=endpoint_source_id,
                    url=item.url,
                    title=item.title,
                    summary=item.summary,
                    published_at=item.published_at,
                    source_lastmod_at=None,
                    discovered_via_json=discovered_via_json,
                    discovery_sources_json=discovery_sources_json,
                )
                saved += 1

            mark_endpoint_success(conn, endpoint["id"])
            logger.info(
                "Feed done: %s | parsed=%s | saved=%s | skipped=%s",
                endpoint["url"], len(parsed.items), saved, skipped_irrelevant,
            )

        except Exception as exc:
            mark_endpoint_error(conn, endpoint["id"], str(exc))
            logger.exception("Feed failed: %s", endpoint["url"])


def discover_sitemaps_for_sources(conn, http_client: HttpClient, stop_event=None, source_id: int | None = None, force: bool = False) -> None:
    interval = 0 if force else SITEMAP_DISCOVERY_INTERVAL_SECONDS
    sources = list_sources_due_for_sitemap_discovery(
        conn, interval, source_id=source_id,
    )
    logger.info("Sources due for sitemap discovery: %s", len(sources))

    for source in sources:
        if stop_event and stop_event.is_set():
            logger.info("Stop requested — aborting sitemap discovery")
            return
        logger.info("Discovering sitemaps for source: %s", source["domain"])

        try:
            sitemap_urls = discover_sitemap_endpoints(http_client, source["base_url"])

            kept = 0
            skipped = 0

            for sitemap_url in sitemap_urls:
                filter_reason = sitemap_filter_reason(sitemap_url, source["domain"])
                if filter_reason:
                    skipped += 1
                    continue
                upsert_endpoint(
                    conn, endpoint_type="sitemap", url=sitemap_url, source_id=source["id"],
                )
                kept += 1

            mark_source_sitemap_discovery_success(conn, source["id"])
            logger.info(
                "Sitemap discovery complete: %s | found=%s | kept=%s | skipped=%s",
                source["domain"], len(sitemap_urls), kept, skipped,
            )

        except Exception as exc:
            mark_source_sitemap_discovery_error(conn, source["id"], str(exc))
            logger.exception("Sitemap discovery failed for %s: %s", source["domain"], exc)


def ingest_sitemaps(conn, http_client: HttpClient, robots: RobotsCache, stop_event=None, source_id: int | None = None, force: bool = False) -> None:
    interval = 0 if force else SITEMAP_FETCH_INTERVAL_SECONDS
    endpoints = list_endpoints_due(conn, "sitemap", interval, source_id=source_id)
    logger.info("Due sitemap endpoints: %s", len(endpoints))

    for endpoint in endpoints:
        if stop_event and stop_event.is_set():
            logger.info("Stop requested — aborting sitemap ingestion")
            return
        logger.info("Fetching sitemap: %s", endpoint["url"])

        try:
            items = iter_sitemap_urls(
                http_client,
                endpoint["url"],
                MAX_SITEMAP_URLS_PER_SOURCE,
                MAX_PLAINTEXT_URLS_PER_SITEMAP,
                min_date=MIN_ARTICLE_DATE,
                sitemap_filter_fn=sitemap_filter_reason,
                source_domain=domain_from_url(endpoint["url"]),
            )

            saved = 0
            skipped_irrelevant = 0

            endpoint_source = (
                get_source_by_id(conn, endpoint["source_id"])
                if endpoint["source_id"] is not None
                else None
            )
            source_domain = (
                endpoint_source["domain"]
                if endpoint_source
                else domain_from_url(endpoint["url"])
            )

            candidate_items = []
            ep_source_id = endpoint["source_id"]
            for item in items:
                if not is_probably_content_url(item.url):
                    continue
                if item.lastmod_at and item.lastmod_at < MIN_ARTICLE_DATE:
                    skipped_irrelevant += 1
                    continue
                if not robots.is_allowed(item.url):
                    logger.debug("robots.txt disallows sitemap article: %s", item.url)
                    skipped_irrelevant += 1
                    continue
                filter_reason = article_filter_reason(item.url, None, None, source_domain)
                if filter_reason:
                    skipped_irrelevant += 1
                    continue
                candidate_items.append(item)

            if ep_source_id is None and candidate_items:
                source = _ensure_source(conn, candidate_items[0].url)
                ep_source_id = source["id"]
                source_domain = source["domain"]
                upsert_endpoint(
                    conn,
                    endpoint_type="sitemap",
                    url=endpoint["url"],
                    source_id=ep_source_id,
                )

            existing_map = get_articles_by_urls_batch(conn, [i.url for i in candidate_items])

            for item in candidate_items:
                existing = existing_map.get(item.url)
                if existing and existing["status"] in _TERMINAL_STATUSES:
                    skipped_irrelevant += 1
                    continue
                discovered_via_json = _merge_json_list(
                    existing["discovered_via_json"] if existing else None, "sitemap",
                )
                discovery_sources_json = _merge_json_list(
                    existing["discovery_sources_json"] if existing else None,
                    endpoint["url"],
                )
                upsert_article(
                    conn,
                    source_id=ep_source_id,
                    url=item.url,
                    title=None,
                    summary=None,
                    published_at=None,
                    source_lastmod_at=item.lastmod_at,
                    discovered_via_json=discovered_via_json,
                    discovery_sources_json=discovery_sources_json,
                )
                saved += 1

            mark_endpoint_success(conn, endpoint["id"])
            logger.info(
                "Sitemap done: %s | parsed=%s | saved=%s | skipped=%s",
                endpoint["url"], len(items), saved, skipped_irrelevant,
            )

        except Exception as exc:
            mark_endpoint_error(conn, endpoint["id"], str(exc))
            logger.exception("Sitemap failed: %s", endpoint["url"])


# ---------------------------------------------------------------------------
# Enrich worker — runs one batch per call, called repeatedly by the pool
# ---------------------------------------------------------------------------

def _enrich_batch(pool, http_client: HttpClient, robots: RobotsCache, stop_event, source_id) -> int:
    """Grab a locked batch of articles, enrich them, return count processed."""
    with pool.connection() as conn:
        articles = get_pending_articles(conn, ENRICH_LIMIT_PER_RUN, source_id=source_id)

    if not articles:
        return 0

    source_domain_cache: dict[int, str] = {}
    processed = 0

    for article in articles:
        if stop_event and stop_event.is_set():
            break

        source_domain = domain_from_url(article["url"])
        if article["source_id"] is not None:
            cached = source_domain_cache.get(article["source_id"])
            if cached is None:
                with pool.connection() as conn:
                    source = get_source_by_id(conn, article["source_id"])
                if source:
                    cached = source["domain"]
                    source_domain_cache[article["source_id"]] = cached
            if cached:
                source_domain = cached

        filter_reason = article_filter_reason(
            article["url"], article["title"], article["summary"], source_domain,
        )
        if filter_reason:
            with pool.connection() as conn:
                mark_article_filtered(
                    conn,
                    article_id=article["id"],
                    reason=filter_reason,
                    title=article.get("title"),
                    published_at=article.get("published_at"),
                )
            logger.info("Filtered id=%s reason=%s", article["id"], filter_reason)
            processed += 1
            continue

        if not robots.is_allowed(article["url"]):
            with pool.connection() as conn:
                mark_article_filtered(
                    conn,
                    article_id=article["id"],
                    reason="robots.txt disallow",
                    title=article.get("title"),
                    published_at=article.get("published_at"),
                )
            logger.info("robots.txt disallows enrichment: %s", article["url"])
            processed += 1
            continue

        logger.info("Enriching: %s", article["url"])

        try:
            html = http_client.get_text(article["url"])
            extracted = extract_article(html, article["url"])

            text = (extracted.text or "").strip()
            if len(text) < MIN_ARTICLE_LENGTH:
                logger.info(
                    "Extracted article text too short (%d chars, html=%d chars)",
                    len(text), len(html or ""),
                )

            indicators = extract_indicators(text)
            content_hash = sha256_text(text)

            with pool.connection() as conn:
                primary = find_duplicate_primary(conn, content_hash, article["id"])
            if primary:
                with pool.connection() as conn:
                    mark_article_duplicate(conn, article_id=article["id"], canonical_id=primary["id"])
                logger.info(
                    "Duplicate id=%s -> primary id=%s", article["id"], primary["id"],
                )
                processed += 1
                continue

            resolved_date = extracted.published_at or article["published_at"]
            if resolved_date and resolved_date < MIN_ARTICLE_DATE:
                with pool.connection() as conn:
                    mark_article_outdated(
                        conn,
                        article_id=article["id"],
                        title=extracted.title or article.get("title"),
                        published_at=resolved_date,
                    )
                logger.info("Outdated id=%s date=%s", article["id"], resolved_date.date())
                processed += 1
                continue

            if not is_cyber_relevant(text, source_domain):
                with pool.connection() as conn:
                    mark_article_filtered(
                        conn,
                        article_id=article["id"],
                        reason="no cyber relevance",
                        title=extracted.title or article.get("title"),
                        published_at=resolved_date,
                    )
                logger.info("No cyber relevance id=%s", article["id"])
                processed += 1
                continue

            with pool.connection() as conn:
                mark_article_enriched(
                    conn,
                    article_id=article["id"],
                    canonical_url=extracted.canonical_url,
                    title=extracted.title or article["title"],
                    published_at=resolved_date,
                    article_text=text,
                    content_hash=content_hash,
                    indicators_json=json_dump(indicators),
                )
            logger.info("Enriched id=%s", article["id"])
            processed += 1

        except Exception as exc:
            with pool.connection() as conn:
                mark_article_error(conn, article_id=article["id"], error=str(exc))
            logger.exception("Enrichment failed: %s", article["url"])
            processed += 1

    return processed


# ---------------------------------------------------------------------------
# Categorize worker
# ---------------------------------------------------------------------------

def _categorize_batch(pool, stop_event, source_id) -> int:
    """Grab a locked batch of enriched articles, categorize them, return count."""
    with pool.connection() as conn:
        articles = get_uncategorized_articles(conn, CATEGORIZE_LIMIT_PER_RUN, source_id=source_id)

    if not articles:
        return 0

    processed = 0
    for article in articles:
        if stop_event and stop_event.is_set():
            break
        try:
            text = article.get("article_text")
            if text is None and article.get("canonical_id"):
                with pool.connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT article_text FROM articles WHERE id = %s",
                            (article["canonical_id"],),
                        )
                        row = cur.fetchone()
                        if row:
                            text = row["article_text"]

            cats = extract_categories(
                title=article.get("title"),
                summary=article.get("summary"),
                text=text,
            )
            with pool.connection() as conn:
                mark_article_categorized(
                    conn, article_id=article["id"], categories_json=json_dump(cats),
                )
            logger.debug("Categorized id=%s: %s", article["id"], cats)
            processed += 1

        except Exception as exc:
            logger.exception("Categorization failed for id=%s: %s", article["id"], exc)
            processed += 1

    return processed


# ---------------------------------------------------------------------------
# Continuous runner
# ---------------------------------------------------------------------------

def _gather_loop(pool, http_client: HttpClient, robots: RobotsCache, stop_event: threading.Event, source_id, force: bool) -> None:
    """Runs feed + sitemap ingestion on intervals until stop_event is set."""
    logger.info("Gather loop started")
    last_feed_run: float = 0.0
    last_sitemap_discovery_run: float = 0.0
    last_sitemap_fetch_run: float = 0.0

    while not stop_event.is_set():
        now = time.monotonic()

        feed_due = force or (now - last_feed_run >= FEED_FETCH_INTERVAL_SECONDS)
        sitemap_discovery_due = force or (now - last_sitemap_discovery_run >= SITEMAP_DISCOVERY_INTERVAL_SECONDS)
        sitemap_fetch_due = force or (now - last_sitemap_fetch_run >= SITEMAP_FETCH_INTERVAL_SECONDS)

        if feed_due:
            try:
                with pool.connection() as conn:
                    if source_id is None:
                        register_feed_endpoints(conn)
                        register_sitemap_sources(conn)
                    ingest_feeds(conn, http_client, stop_event, source_id=source_id, force=force)
                last_feed_run = time.monotonic()
            except Exception:
                logger.exception("Gather loop error (feeds)")

        if stop_event.is_set():
            break

        if sitemap_discovery_due:
            try:
                with pool.connection() as conn:
                    discover_sitemaps_for_sources(conn, http_client, stop_event, source_id=source_id, force=force)
                last_sitemap_discovery_run = time.monotonic()
            except Exception:
                logger.exception("Gather loop error (sitemap discovery)")

        if stop_event.is_set():
            break

        if sitemap_fetch_due:
            try:
                with pool.connection() as conn:
                    ingest_sitemaps(conn, http_client, robots, stop_event, source_id=source_id, force=force)
                last_sitemap_fetch_run = time.monotonic()
            except Exception:
                logger.exception("Gather loop error (sitemap fetch)")

        # Sleep until the next stage is due, checking stop_event every second
        now = time.monotonic()
        next_feed_in = max(0, FEED_FETCH_INTERVAL_SECONDS - (now - last_feed_run))
        next_sitemap_discovery_in = max(0, SITEMAP_DISCOVERY_INTERVAL_SECONDS - (now - last_sitemap_discovery_run))
        next_sitemap_fetch_in = max(0, SITEMAP_FETCH_INTERVAL_SECONDS - (now - last_sitemap_fetch_run))
        sleep_total = int(min(next_feed_in, next_sitemap_discovery_in, next_sitemap_fetch_in))
        logger.info(
            "Gather idle — next feed in %ds, next sitemap fetch in %ds",
            int(next_feed_in), int(next_sitemap_fetch_in),
        )
        elapsed = 0
        while elapsed < sleep_total and not stop_event.is_set():
            time.sleep(1)
            elapsed += 1

    logger.info("Gather loop stopped")


def _worker_loop(name: str, batch_fn, stop_event: threading.Event, idle_sleep: float = 2.0) -> None:
    """Continuously drain a queue by calling batch_fn until stop_event is set."""
    logger.info("%s started", name)
    _idle_log_interval = 60.0  # log "queue empty" at most once per minute
    _last_idle_log: float = 0.0
    while not stop_event.is_set():
        try:
            processed = batch_fn()
            if processed == 0:
                now = time.monotonic()
                if now - _last_idle_log >= _idle_log_interval:
                    logger.debug("%s queue empty — waiting", name)
                    _last_idle_log = now
                stop_event.wait(idle_sleep)
            else:
                _last_idle_log = 0.0  # reset so next idle period logs immediately
        except Exception:
            logger.exception("%s batch error", name)
            stop_event.wait(idle_sleep)
    logger.info("%s stopped", name)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_pipeline(
    stop_event=None,
    source_id: int | None = None,
    force: bool = False,
    stage: str | None = None,
) -> None:
    """Start the continuous pipeline.

    Creates the DB schema if it doesn't exist (safe on fresh DB).
    Runs until stop_event is set (or forever if stop_event is None).

    stage: None = all stages, "ingest" = gather only,
           "enrich" = enrichment only, "categorize" = categorize only.
    """
    if stop_event is None:
        stop_event = threading.Event()

    # Bootstrap: init schema and register sources on a plain connection first
    bootstrap_conn = get_connection(DATABASE_DSN)
    try:
        init_db(bootstrap_conn)
        if stage in (None, "ingest") and source_id is None:
            register_feed_endpoints(bootstrap_conn)
            register_sitemap_sources(bootstrap_conn)
    finally:
        bootstrap_conn.close()

    pool = ConnectionPool(
        conninfo=DATABASE_DSN,
        min_size=2,
        max_size=ENRICH_WORKERS + CATEGORIZE_WORKERS + 4,
        open=True,
        kwargs={"row_factory": dict_row},
    )

    http_client = HttpClient(
        timeout=REQUEST_TIMEOUT,
        impersonate=IMPERSONATE,
        min_seconds_between_requests_per_domain=MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN,
    )
    robots = RobotsCache(http_client)

    run_ingest = stage in (None, "ingest")
    run_enrich = stage in (None, "enrich")
    run_categorize = stage in (None, "categorize")

    threads: list[threading.Thread] = []

    # --- Gather thread ---
    if run_ingest:
        t = threading.Thread(
            target=_gather_loop,
            args=(pool, http_client, robots, stop_event, source_id, force),
            name="gather",
            daemon=True,
        )
        t.start()
        threads.append(t)

    # --- Enrich worker threads ---
    if run_enrich:
        for i in range(ENRICH_WORKERS):
            t = threading.Thread(
                target=_worker_loop,
                args=(
                    f"enrich-{i}",
                    lambda _p=pool, _h=http_client, _r=robots, _s=stop_event, _sid=source_id: _enrich_batch(_p, _h, _r, _s, _sid),
                    stop_event,
                ),
                name=f"enrich-{i}",
                daemon=True,
            )
            t.start()
            threads.append(t)

    # --- Categorize worker threads ---
    if run_categorize:
        for i in range(CATEGORIZE_WORKERS):
            t = threading.Thread(
                target=_worker_loop,
                args=(
                    f"categorize-{i}",
                    lambda _p=pool, _s=stop_event, _sid=source_id: _categorize_batch(_p, _s, _sid),
                    stop_event,
                    5.0,
                ),
                name=f"categorize-{i}",
                daemon=True,
            )
            t.start()
            threads.append(t)

    logger.info(
        "Pipeline running: gather=%s enrich_workers=%s categorize_workers=%s",
        run_ingest, ENRICH_WORKERS if run_enrich else 0, CATEGORIZE_WORKERS if run_categorize else 0,
    )

    # Block until stop is requested, then wait for all threads to exit
    try:
        while not stop_event.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("KeyboardInterrupt — stopping pipeline")
        stop_event.set()

    for t in threads:
        t.join(timeout=30)

    try:
        with pool.connection() as conn:
            counts = get_counts(conn)
        logger.info("Pipeline stopped: %s", counts)
    except Exception:
        pass

    pool.close()
