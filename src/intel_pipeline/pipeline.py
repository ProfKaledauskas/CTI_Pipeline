from collections import Counter
import logging

from .articles import extract_article
from .config import (
    DATABASE_DSN,
    ENRICH_LIMIT_PER_RUN,
    FEED_FETCH_INTERVAL_SECONDS,
    FEED_FILE,
    IMPERSONATE,
    MAX_PLAINTEXT_URLS_PER_SITEMAP,
    MAX_SITEMAP_URLS_PER_SOURCE,
    MIN_ARTICLE_LENGTH,
    REQUEST_TIMEOUT,
    SITEMAP_DISCOVERY_INTERVAL_SECONDS,
    SITEMAP_FETCH_INTERVAL_SECONDS,
    MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN,
)
from .db import (
    get_article_by_url,
    get_connection,
    get_counts,
    get_pending_articles,
    get_source_by_id,
    init_db,
    list_endpoints_due,
    list_sources_due_for_sitemap_discovery,
    find_duplicate_primary,
    mark_article_duplicate,
    mark_article_enriched,
    mark_article_error,
    mark_article_filtered,
    mark_endpoint_error,
    mark_endpoint_success,
    mark_source_sitemap_discovery_error,
    mark_source_sitemap_discovery_success,
    upsert_article,
    upsert_endpoint,
    upsert_source,
)
from .feeds import parse_feed
from .indicators import extract_indicators
from .relevance import article_filter_reason, sitemap_filter_reason
from .sitemaps import discover_sitemap_endpoints, iter_sitemap_urls
from .utils import (
    HttpClient,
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


def _is_same_source_domain(url: str, source_domain: str | None) -> bool:
    if not source_domain:
        return False

    candidate_domain = domain_from_url(url)
    return(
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

    return upsert_source(
        conn,
        domain=domain,
        base_url=base_url,
        name=source_name,
    )


def _choose_feed_source_url(endpoint_url: str, parsed) -> str:
    endpoint_domain = domain_from_url(endpoint_url)
    parsed_site_url = normalize_url(parsed.site_url or "")
    parsed_site_domain = (
        domain_from_url(parsed_site_url) if parsed_site_url else ""
    )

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


def register_feed_endpoints(conn) -> None:
    if not FEED_FILE.exists():
        raise FileNotFoundError(f"Feed file not found: {FEED_FILE}")

    feed_urls = [normalize_url(item) for item in load_nonempty_lines(FEED_FILE)]
    count = 0

    for feed_url in feed_urls:
        if not feed_url:
            continue

        upsert_endpoint(
            conn,
            endpoint_type="feed",
            url=feed_url,
            source_id=None,
        )
        count += 1

    logger.info("Registered %s feed endpoints", count)


def ingest_feeds(conn, http_client: HttpClient) -> None:
    endpoints = list_endpoints_due(
        conn,
        "feed",
        FEED_FETCH_INTERVAL_SECONDS,
    )
    logger.info("Due feed endpoints: %s", len(endpoints))

    for endpoint in endpoints:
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

            for item in parsed.items:
                if not _is_same_source_domain(item.url, source_domain):
                    logger.warning(
                        "Skipping off-domain feed item: feed=%s item=%s",
                        endpoint["url"],
                        item.url,
                    )
                    continue

                filter_reason = article_filter_reason(
                    item.url,
                    item.title,
                    item.summary,
                    source_domain,
                )
                if filter_reason:
                    skipped_irrelevant += 1
                    continue

                existing = get_article_by_url(conn, item.url)

                discovered_via_json = _merge_json_list(
                    existing["discovered_via_json"] if existing else None,
                    "feed",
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
                endpoint["url"],
                len(parsed.items),
                saved,
                skipped_irrelevant,
            )

        except Exception as exc:
            mark_endpoint_error(conn, endpoint["id"], str(exc))
            logger.exception("Feed failed: %s", endpoint["url"])


def discover_sitemaps_for_sources(conn, http_client: HttpClient) -> None:
    sources = list_sources_due_for_sitemap_discovery(
        conn,
        SITEMAP_DISCOVERY_INTERVAL_SECONDS,
    )
    logger.info("Sources due for sitemap discovery: %s", len(sources))

    for source in sources:
        logger.info("Discovering sitemaps for source: %s", source["domain"])

        try:
            sitemap_urls = discover_sitemap_endpoints(
                http_client,
                source["base_url"],
            )

            kept = 0
            skipped = 0

            for sitemap_url in sitemap_urls:
                filter_reason = sitemap_filter_reason(
                    sitemap_url,
                    source["domain"],
                )
                if filter_reason:
                    skipped += 1
                    continue

                upsert_endpoint(
                    conn,
                    endpoint_type="sitemap",
                    url=sitemap_url,
                    source_id=source["id"],
                )
                kept += 1

            mark_source_sitemap_discovery_success(conn, source["id"])
            logger.info(
                "Sitemap discovery complete: %s | found=%s | kept=%s | "
                "skipped=%s",
                source["domain"],
                len(sitemap_urls),
                kept,
                skipped,
            )

        except Exception as exc:
            mark_source_sitemap_discovery_error(conn, source["id"], str(exc))
            logger.exception(
                "Sitemap discovery failed for %s: %s",
                source["domain"],
                exc,
            )

def ingest_sitemaps(conn, http_client: HttpClient) -> None:
    endpoints = list_endpoints_due(
        conn,
        "sitemap",
        SITEMAP_FETCH_INTERVAL_SECONDS,
    )
    logger.info("Due sitemap endpoints: %s", len(endpoints))

    for endpoint in endpoints:
        logger.info("Fetching sitemap: %s", endpoint["url"])

        try:
            items = iter_sitemap_urls(
                http_client,
                endpoint["url"],
                MAX_SITEMAP_URLS_PER_SOURCE,
                MAX_PLAINTEXT_URLS_PER_SITEMAP,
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

            for item in items:
                if not is_probably_content_url(item.url):
                    continue

                filter_reason = article_filter_reason(
                    item.url,
                    None,
                    None,
                    source_domain,
                )
                if filter_reason:
                    skipped_irrelevant += 1
                    continue

                source_id = endpoint["source_id"]
                if source_id is None:
                    source = _ensure_source(conn, item.url)
                    source_id = source["id"]
                    source_domain = source["domain"]
                    upsert_endpoint(
                        conn,
                        endpoint_type="sitemap",
                        url=endpoint["url"],
                        source_id=source_id,
                    )

                existing = get_article_by_url(conn, item.url)

                discovered_via_json = _merge_json_list(
                    existing["discovered_via_json"] if existing else None,
                    "sitemap",
                )
                discovery_sources_json = _merge_json_list(
                    existing["discovery_sources_json"] if existing else None,
                    endpoint["url"],
                )

                upsert_article(
                    conn,
                    source_id=source_id,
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
                endpoint["url"],
                len(items),
                saved,
                skipped_irrelevant,
            )

        except Exception as exc:
            mark_endpoint_error(conn, endpoint["id"], str(exc))
            logger.exception("Sitemap failed: %s", endpoint["url"])

def enrich_pending_articles(conn, http_client: HttpClient) -> None:
    pending_articles = get_pending_articles(conn, ENRICH_LIMIT_PER_RUN)
    logger.info("Pending articles for enrichment: %s", len(pending_articles))

    source_domain_cache: dict[int, str] = {}

    for article in pending_articles:
        source_domain = domain_from_url(article["url"])

        if article["source_id"] is not None:
            cached = source_domain_cache.get(article["source_id"])
            if cached is None:
                source = get_source_by_id(conn, article["source_id"])
                if source:
                    cached = source["domain"]
                    source_domain_cache[article["source_id"]] = cached

            if cached:
                source_domain = cached

        filter_reason = article_filter_reason(
            article["url"],
            article["title"],
            article["summary"],
            source_domain,
        )
        if filter_reason:
            mark_article_filtered(
                conn,
                article_id=article["id"],
                reason=filter_reason,
            )
            logger.info(
                "Filtered article id=%s | url=%s | reason=%s",
                article["id"],
                article["url"],
                filter_reason,
            )
            continue

        logger.info("Enriching: %s", article["url"])

        try:
            html = http_client.get_text(article["url"])
            extracted = extract_article(html, article["url"])

            text = (extracted.text or "").strip()
            if len(text) < MIN_ARTICLE_LENGTH:
                logger.info(
                    f"Extracted article text too short ({len(text)} chars)"
                )

            indicators = extract_indicators(text)
            content_hash = sha256_text(text)

            primary = find_duplicate_primary(conn, content_hash, article["id"])
            if primary:
                mark_article_duplicate(
                    conn,
                    article_id=article["id"],
                    canonical_id=primary["id"],
                )
                logger.info(
                    "Duplicate article id=%s -> primary id=%s url=%s",
                    article["id"],
                    primary["id"],
                    primary["url"],
                )
                continue

            mark_article_enriched(
                conn,
                article_id=article["id"],
                canonical_url=extracted.canonical_url,
                title=extracted.title or article["title"],
                published_at=extracted.published_at or article["published_at"],
                article_text=text,
                content_hash=content_hash,
                indicators_json=json_dump(indicators),
            )

            logger.info("Enriched article id=%s", article["id"])

        except Exception as exc:
            mark_article_error(
                conn,
                article_id=article["id"],
                error=str(exc),
            )
            logger.exception("Enrichment failed: %s", article["url"])

def run_pipeline() -> None:
    conn = get_connection(DATABASE_DSN)

    try:
        init_db(conn)

        http_client = HttpClient(
            timeout=REQUEST_TIMEOUT,
            impersonate=IMPERSONATE,
            min_seconds_between_requests_per_domain = (
                MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN
            )
        )

        register_feed_endpoints(conn)
        ingest_feeds(conn, http_client)
        discover_sitemaps_for_sources(conn, http_client)
        ingest_sitemaps(conn, http_client)
        enrich_pending_articles(conn, http_client)

        counts = get_counts(conn)
        logger.info("Run complete: %s", counts)

    finally:
        conn.close()