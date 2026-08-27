"""Continuous threat-intelligence pipeline: fetch → enrich → categorize.

Concurrency model (all plain threads, no asyncio)
-------------------------------------------------
The pipeline runs three stages as long-lived daemon threads that share
one Postgres connection pool and one HTTP client:

1. Gather (1 thread, ``_gather_loop``): every FEED_FETCH_INTERVAL_SECONDS
   it fetches every due feed *serially* and writes newly discovered
   articles as ``status='discovered'``. This is the only serial stage.

2. Enrich (ENRICH_WORKERS threads, ``_enrich_batch``): download each
   article, extract text/indicators, dedupe, apply relevance gates.
   I/O-bound (network), so threads run in parallel despite the GIL.

3. Categorize (CATEGORIZE_WORKERS threads, ``_categorize_batch``): tag
   countries/sectors/threat-groups. CPU-bound keyword matching.

Stages 2 and 3 do not talk to each other directly. They pull work from
the ``articles`` table with ``SELECT ... FOR UPDATE SKIP LOCKED``. Because
that row lock is released as soon as the batch is fetched (long before the
slow per-article work finishes), enrich additionally *claims* each batch by
stamping ``enrich_claimed_at`` in the same statement (see
``get_pending_articles``), so other workers skip in-flight rows instead of
re-fetching them. That makes the worker pools a self-balancing job queue:
add threads (or even a second process/machine against the same DB) and
throughput scales without any extra coordination code.

Scaling knobs: INTEL_ENRICH_WORKERS, INTEL_CATEGORIZE_WORKERS, and the
pool ``max_size`` below.
"""

import functools
import logging
import os
import threading
import time
from collections import Counter
from datetime import datetime, timezone

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from ..analysis import (
    article_filter_reason,
    extract_iocs,
    extract_outbound_links,
    indicators_to_blob,
)
from ..analysis.ai_labeler import AiLabelError, label_article
from ..analysis.categories import extract_categories
from ..analysis.incidents import cluster_incidents
from ..analysis.topics import classify_topics, is_intel_relevant
from ..collectors import build_collectors, collect_all
from ..config import (
    AI_LABEL_MAX_ATTEMPTS,
    AI_LABELING_ENABLED,
    AI_RELABEL_INTERVAL_SECONDS,
    AI_RELABEL_LIMIT_PER_RUN,
    CATEGORIZE_LIMIT_PER_RUN,
    CVE_ENRICH_ENABLED,
    DATABASE_DSN,
    ENRICH_CLAIM_LEASE_SECONDS,
    ENRICH_LIMIT_PER_RUN,
    FEED_FETCH_INTERVAL_SECONDS,
    FEED_FILE,
    IMPERSONATE,
    INCIDENT_CLUSTERING_ENABLED,
    INCIDENT_INTERVAL_SECONDS,
    IOC_FEED_INTERVAL_SECONDS,
    IOC_FEEDS_ENABLED,
    MIN_ARTICLE_LENGTH,
    MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN,
    NEAR_DUP_ENABLED,
    RATE_LIMIT_OVERRIDES,
    REQUEST_TIMEOUT,
    SIMHASH_MAX_DISTANCE,
    STIX_EXPORT_BATCH,
    STIX_EXPORT_INTERVAL_SECONDS,
    STIX_EXPORT_MODE,
    STIX_SKIP_EMPTY,
)
from ..db import (
    apply_ai_labels,
    bump_label_attempt,
    find_duplicate_primary,
    find_near_duplicate_candidates,
    get_article_cve_values,
    get_articles_by_urls_batch,
    get_connection,
    get_counts,
    get_pending_articles,
    get_pending_label_articles,
    get_source_by_id,
    get_uncategorized_articles,
    init_db,
    list_endpoints_due,
    mark_article_categorized,
    mark_article_duplicate,
    mark_article_enriched,
    mark_article_error,
    mark_article_filtered,
    mark_article_outdated,
    mark_article_pending_label,
    mark_endpoint_error,
    mark_endpoint_success,
    upsert_article,
    upsert_article_indicators,
    upsert_endpoint,
    upsert_source,
)
from ..enrichment import enrich_cves, enrich_nvd_cvss
from ..export import build_exporter, export_pending
from ..http import (
    BrowserFetcher,
    DomainRateLimiter,
    HttpClient,
    HttpError,
    NetworkError,
    RobotsCache,
    fetch_rss_plain,
    get_reddit_client,
    looks_like_challenge,
)
from ..utils import (
    bands_to_simhash,
    base_url_from_url,
    domain_from_url,
    hamming_distance,
    is_periodic_digest,
    json_dump,
    json_load_list,
    load_nonempty_lines,
    normalize_url,
    sha256_text,
    simhash,
    simhash_bands,
)
from .articles import extract_article
from .feeds import parse_feed

logger = logging.getLogger(__name__)

MIN_ARTICLE_DATE = datetime(2025, 1, 1, tzinfo=timezone.utc)
_TERMINAL_STATUSES = frozenset({"enriched", "filtered", "outdated", "error"})

# ---------------------------------------------------------------------------
# Worker counts — tunable via env if needed later
# ---------------------------------------------------------------------------
ENRICH_WORKERS = int(os.getenv("INTEL_ENRICH_WORKERS", "4"))
CATEGORIZE_WORKERS = int(os.getenv("INTEL_CATEGORIZE_WORKERS", "2"))

# HTTP statuses where a plain-client failure is worth retrying through the
# browser fallback: bot-walls (403), rate-limit walls (429), and the 503s
# some WAFs serve to non-browser clients.
BROWSER_FALLBACK_STATUSES = frozenset({403, 429, 503})

# libcurl transport-error codes where a real browser (its own TLS stack and
# fingerprint) may succeed where curl_cffi failed. DNS (6) is excluded: a
# host that won't resolve won't resolve for the browser either.
BROWSER_RECOVERABLE_CURL_CODES = frozenset(
    {
        7,  # COULDNT_CONNECT
        28,  # OPERATION_TIMEDOUT
        35,  # SSL_CONNECT_ERROR
        52,  # GOT_NOTHING
        55,  # SEND_ERROR
        56,  # RECV_ERROR (connection closed abruptly)
        58,  # SSL_CERTPROBLEM
        60,  # PEER_FAILED_VERIFICATION (cert chain)
    }
)

# Feeds whose items legitimately link off-domain (the feed aggregates other
# sites), so the same-source-domain guard must not drop their items.
AGGREGATOR_SOURCE_DOMAINS = frozenset({"reddit.com"})

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_same_source_domain(url: str, source_domain: str | None) -> bool:
    # Feeds occasionally list off-domain items (syndication, ads); we only
    # ingest items whose host matches the feed's own domain or a subdomain.
    if not source_domain:
        return False
    candidate_domain = domain_from_url(url)
    return candidate_domain == source_domain or candidate_domain.endswith(
        f".{source_domain}"
    )


def _merge_json_list(existing_json: str | None, new_value: str) -> str:
    values = set(json_load_list(existing_json))
    values.add(new_value)
    return json_dump(sorted(values))


# Override feed-derived source names where the feed title is generic,
# dynamic, or unhelpful.
_FEED_NAME_OVERRIDES: dict[str, str] = {
    "www.crowdstrike.com": "CrowdStrike Blog",
    "crowdstrike.com": "CrowdStrike Blog",
    "www.darktrace.com": "Darktrace Blog",
    "darktrace.com": "Darktrace Blog",
    "www.paloaltonetworks.com": "Palo Alto Networks Blog",
    "paloaltonetworks.com": "Palo Alto Networks Blog",
    "unit42.paloaltonetworks.com": "Palo Alto Unit 42",
    "blog.talosintelligence.com": "Talos Intelligence Blog",
    "www.microsoft.com": "Microsoft Security Blog",
    "microsoft.com": "Microsoft Security Blog",
    "research.checkpoint.com": "Check Point Research",
    "www.welivesecurity.com": "ESET WeLiveSecurity",
    "welivesecurity.com": "ESET WeLiveSecurity",
    "isc.sans.edu": "SANS Internet Storm Center",
    "www.levelblue.com": "LevelBlue Blog",
    "levelblue.com": "LevelBlue Blog",
    "easydmarc.com": "EasyDMARC Blog",
    "www.mandiant.com": "Mandiant Blog",
    "mandiant.com": "Mandiant Blog",
    "militarnyi.com": "Militarnyi",
    "vsquare.org": "VSquare",
    "gbhackers.com": "GBHackers",
    "cnnpressroom.blogs.cnn.com": "CNN Security",
    "kyivindependent.com": "Kyiv Independent",
}


def _ensure_source(conn, url: str, name: str | None = None) -> dict:
    domain = domain_from_url(url)
    base_url = base_url_from_url(url)
    source_name = _FEED_NAME_OVERRIDES.get(domain) or name or domain
    return upsert_source(
        conn, domain=domain, base_url=base_url, name=source_name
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


# ---------------------------------------------------------------------------
# Ingest helpers
# ---------------------------------------------------------------------------


def register_feed_endpoints(conn) -> None:
    if not FEED_FILE.exists():
        raise FileNotFoundError(f"Feed file not found: {FEED_FILE}")

    feed_urls = [
        normalize_url(item) for item in load_nonempty_lines(FEED_FILE)
    ]
    count = 0

    for feed_url in feed_urls:
        if not feed_url:
            continue
        upsert_endpoint(
            conn, endpoint_type="feed", url=feed_url, source_id=None
        )
        count += 1

    logger.info("Registered %s feed endpoints", count)


def ingest_feeds(
    conn,
    http_client: HttpClient,
    stop_event=None,
    source_id: int | None = None,
    force: bool = False,
    browser: BrowserFetcher | None = None,
) -> None:
    interval = 0 if force else FEED_FETCH_INTERVAL_SECONDS
    endpoints = list_endpoints_due(conn, "feed", interval, source_id=source_id)
    logger.info("Due feed endpoints: %s", len(endpoints))

    for endpoint in endpoints:
        if stop_event and stop_event.is_set():
            logger.info("Stop requested — aborting feed ingestion")
            return
        logger.info("Fetching feed: %s", endpoint["url"])

        try:
            content = _fetch_feed_bytes(http_client, browser, endpoint["url"])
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

            # Aggregators (e.g. Reddit) legitimately link off-domain, so the
            # same-source-domain guard would wrongly drop every item.
            is_aggregator = source_domain in AGGREGATOR_SOURCE_DOMAINS

            candidate_items = []
            for item in parsed.items:
                if not is_aggregator and not _is_same_source_domain(
                    item.url, source_domain
                ):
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
                if item.published_at and item.published_at < MIN_ARTICLE_DATE:
                    skipped_irrelevant += 1
                    logger.debug(
                        "Skipping old feed item: %s (%s)",
                        item.url,
                        item.published_at.date(),
                    )
                    continue
                if item.title and item.summary:
                    if not is_intel_relevant(
                        f"{item.title} {item.summary}", source_domain
                    ):
                        skipped_irrelevant += 1
                        logger.debug("Early relevance drop: %s", item.url)
                        continue
                candidate_items.append(item)

            existing_map = get_articles_by_urls_batch(
                conn, [i.url for i in candidate_items]
            )

            for item in candidate_items:
                existing = existing_map.get(item.url)
                if existing and existing["status"] in _TERMINAL_STATUSES:
                    skipped_irrelevant += 1
                    continue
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


# ---------------------------------------------------------------------------
# Enrich worker — runs one batch per call, called repeatedly by the pool
# ---------------------------------------------------------------------------


def _fetch_article_html(
    http_client: HttpClient,
    browser: BrowserFetcher | None,
    url: str,
) -> tuple[str, bool]:
    """Fetch article HTML, escalating to the browser fallback when the
    plain client is blocked. Returns (html, fetched_via_browser)."""
    browser_ok = browser is not None and browser.enabled
    domain = domain_from_url(url)

    if browser_ok and browser.prefers_browser(domain):
        return browser.get_text(url), True

    try:
        html = http_client.get_text(url)
    except HttpError as exc:
        if not browser_ok or exc.status not in BROWSER_FALLBACK_STATUSES:
            raise
        logger.info(
            "Blocked (HTTP %s) — retrying with browser: %s", exc.status, url
        )
    except NetworkError as exc:
        if (
            not browser_ok
            or exc.curl_code not in BROWSER_RECOVERABLE_CURL_CODES
        ):
            raise
        logger.info(
            "Transport error (curl %s) — retrying with browser: %s",
            exc.curl_code,
            url,
        )
    else:
        if not (browser_ok and looks_like_challenge(html)):
            return html, False
        logger.info("Challenge page detected — browser retry: %s", url)

    html = browser.get_text(url)
    browser.remember_domain(domain)
    return html, True


def _fetch_feed_bytes(
    http_client: HttpClient,
    browser: BrowserFetcher | None,
    url: str,
) -> bytes:
    """Fetch raw feed bytes, escalating to the browser fallback when the
    plain client is bot-walled (403/429/503), hits a recoverable transport
    error (TLS/connection), or is handed a challenge page. Reddit feeds go
    through the OAuth API instead (unauthenticated .rss is blocked)."""
    domain = domain_from_url(url)

    if domain == "reddit.com":
        reddit = get_reddit_client()
        if reddit is not None:
            return reddit.get_feed_bytes(url)
        # No OAuth app (Reddit froze self-serve app creation) — fall back to
        # an honest plain .rss fetch, the way OpenCTI's connector does. This
        # lane is rate-limited, not hard-blocked, so honor the reddit.com
        # spacing override before firing (all 9 subreddits share the domain).
        http_client.rate_limiter.wait(url)
        return fetch_rss_plain(url)

    browser_ok = browser is not None and browser.enabled

    if browser_ok and browser.prefers_browser(domain):
        return browser.get_bytes(url)

    try:
        content = http_client.get_bytes(url)
    except HttpError as exc:
        if not browser_ok or exc.status not in BROWSER_FALLBACK_STATUSES:
            raise
        logger.info(
            "Feed blocked (HTTP %s) — retrying with browser: %s",
            exc.status,
            url,
        )
    except NetworkError as exc:
        if (
            not browser_ok
            or exc.curl_code not in BROWSER_RECOVERABLE_CURL_CODES
        ):
            raise
        logger.info(
            "Feed transport error (curl %s) — retrying with browser: %s",
            exc.curl_code,
            url,
        )
    else:
        head = content[:100_000].decode("utf-8", "ignore")
        if not (browser_ok and looks_like_challenge(head)):
            return content
        logger.info("Feed challenge page detected — browser retry: %s", url)

    content = browser.get_bytes(url)
    browser.remember_domain(domain)
    return content


def _find_near_duplicate(conn, fingerprint, bands, article_id, cve_values):
    """Canonical id of a near-duplicate article, or None. CVE-aware: two
    articles citing disjoint CVEs are kept separate even if their text is
    similar (different advisories, similarly worded)."""
    for cand in find_near_duplicate_candidates(conn, bands, article_id):
        if any(cand[f"simhash_b{i}"] is None for i in range(4)):
            continue
        cand_fp = bands_to_simhash(
            cand["simhash_b0"],
            cand["simhash_b1"],
            cand["simhash_b2"],
            cand["simhash_b3"],
        )
        if hamming_distance(fingerprint, cand_fp) > SIMHASH_MAX_DISTANCE:
            continue
        if cve_values:
            cand_cves = get_article_cve_values(conn, cand["id"])
            if cand_cves and not (cve_values & cand_cves):
                continue
        return cand["id"]
    return None


def _enrich_batch(
    pool,
    http_client: HttpClient,
    robots: RobotsCache,
    stop_event,
    source_id,
    browser: BrowserFetcher | None = None,
) -> int:
    """Grab a locked batch of articles, enrich them, return count processed."""
    with pool.connection() as conn:
        articles = get_pending_articles(
            conn,
            ENRICH_LIMIT_PER_RUN,
            source_id=source_id,
            claim_lease_seconds=ENRICH_CLAIM_LEASE_SECONDS,
        )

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
            article["url"],
            article["title"],
            article["summary"],
            source_domain,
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
            logger.info(
                "Filtered id=%s reason=%s", article["id"], filter_reason
            )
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
            html, via_browser = _fetch_article_html(
                http_client, browser, article["url"]
            )
            extracted = extract_article(html, article["url"])
            text = (extracted.text or "").strip()

            if (
                len(text) < MIN_ARTICLE_LENGTH
                and not via_browser
                and browser is not None
                and browser.enabled
            ):
                # Thin text at HTTP 200 usually means a JS-rendered
                # page — retry once with the browser and keep the
                # better extraction.
                try:
                    rendered = browser.get_text(article["url"])
                    re_extracted = extract_article(rendered, article["url"])
                    re_text = (re_extracted.text or "").strip()
                    if len(re_text) > len(text):
                        html, extracted, text = (
                            rendered,
                            re_extracted,
                            re_text,
                        )
                        browser.remember_domain(
                            domain_from_url(article["url"])
                        )
                except Exception:
                    logger.warning(
                        "Browser retry failed: %s",
                        article["url"],
                        exc_info=True,
                    )

            if len(text) < MIN_ARTICLE_LENGTH:
                logger.info(
                    "Extracted article text too short"
                    " (%d chars, html=%d chars)",
                    len(text),
                    len(html or ""),
                )

            iocs = extract_iocs(text, source_domain=source_domain)
            outbound_links = extract_outbound_links(html, article["url"])
            content_hash = sha256_text(text)
            fingerprint = simhash(text) if NEAR_DUP_ENABLED else 0
            bands = simhash_bands(fingerprint) if NEAR_DUP_ENABLED else None

            with pool.connection() as conn:
                primary = find_duplicate_primary(
                    conn, content_hash, article["id"]
                )
                # Fuzzy near-duplicate: the same story reworded across sources.
                # Skipped for periodic digests (boilerplate fools SimHash).
                if (
                    primary is None
                    and NEAR_DUP_ENABLED
                    and not is_periodic_digest(
                        extracted.title or article.get("title")
                    )
                ):
                    cve_values = {i.value for i in iocs if i.type == "cve"}
                    near_id = _find_near_duplicate(
                        conn, fingerprint, bands, article["id"], cve_values
                    )
                    if near_id is not None:
                        primary = {"id": near_id}
            if primary:
                with pool.connection() as conn:
                    mark_article_duplicate(
                        conn,
                        article_id=article["id"],
                        canonical_id=primary["id"],
                    )
                logger.info(
                    "Duplicate id=%s -> primary id=%s",
                    article["id"],
                    primary["id"],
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
                logger.info(
                    "Outdated id=%s date=%s",
                    article["id"],
                    resolved_date.date(),
                )
                processed += 1
                continue

            # Labeling + relevance boundary. AI path labels topics, sectors
            # and countries in one call (actor groups stay on MITRE); on
            # failure the article is parked as 'pending' for the re-label pass.
            # AI-disabled path uses the keyword topic gate, and the separate
            # categorize stage fills sectors/countries/groups by regex.
            article_title = extracted.title or article.get("title")
            categories_json = None
            ai_summary = None
            if AI_LABELING_ENABLED:
                try:
                    ai = label_article(
                        title=article_title,
                        summary=article.get("summary"),
                        text=text,
                    )
                except AiLabelError as exc:
                    with pool.connection() as conn:
                        mark_article_pending_label(
                            conn,
                            article_id=article["id"],
                            canonical_url=extracted.canonical_url,
                            title=article_title,
                            published_at=resolved_date,
                            article_text=text,
                            content_hash=content_hash,
                            indicators_json=json_dump(
                                indicators_to_blob(iocs)
                            ),
                            outbound_links_json=json_dump(outbound_links),
                            simhash_bands=bands,
                            error=str(exc),
                        )
                        upsert_article_indicators(
                            conn,
                            article["id"],
                            article.get("source_id"),
                            iocs,
                            seen_at=resolved_date,
                        )
                    logger.warning(
                        "AI label failed, parked pending id=%s: %s",
                        article["id"],
                        exc,
                    )
                    processed += 1
                    continue
                topics = ai["topics"]
                ai_summary = ai.get("summary") or None
                if topics:
                    categories_json = json_dump(
                        {
                            "countries": ai["countries"],
                            "sectors": ai["sectors"],
                            "groups": ai["actors"],
                            "confidence": ai["confidence"],
                        }
                    )
            else:
                topics = classify_topics(text, source_domain)

            if not topics:
                with pool.connection() as conn:
                    mark_article_filtered(
                        conn,
                        article_id=article["id"],
                        reason="no intel relevance",
                        title=article_title,
                        published_at=resolved_date,
                    )
                logger.info("No intel relevance id=%s", article["id"])
                processed += 1
                continue

            with pool.connection() as conn:
                mark_article_enriched(
                    conn,
                    article_id=article["id"],
                    canonical_url=extracted.canonical_url,
                    title=article_title or article["title"],
                    published_at=resolved_date,
                    article_text=text,
                    content_hash=content_hash,
                    indicators_json=json_dump(indicators_to_blob(iocs)),
                    outbound_links_json=json_dump(outbound_links),
                    simhash_bands=bands,
                    topics_json=json_dump(topics),
                    categories_json=categories_json,
                    ai_summary=ai_summary,
                )
                # Normalized IOCs for cross-article correlation / confidence.
                upsert_article_indicators(
                    conn,
                    article["id"],
                    article.get("source_id"),
                    iocs,
                    seen_at=resolved_date,
                )
            logger.info(
                "Enriched id=%s iocs=%s links=%s",
                article["id"],
                len(iocs),
                len(outbound_links),
            )
            processed += 1

        except Exception as exc:
            with pool.connection() as conn:
                mark_article_error(
                    conn, article_id=article["id"], error=str(exc)
                )
            logger.exception("Enrichment failed: %s", article["url"])
            processed += 1

    return processed


# ---------------------------------------------------------------------------
# Categorize worker
# ---------------------------------------------------------------------------


def _categorize_batch(pool, stop_event, source_id) -> int:
    """Grab a locked batch of enriched articles, categorize them,
    return count."""
    with pool.connection() as conn:
        articles = get_uncategorized_articles(
            conn, CATEGORIZE_LIMIT_PER_RUN, source_id=source_id
        )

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
                    conn,
                    article_id=article["id"],
                    categories_json=json_dump(cats),
                )
            logger.debug("Categorized id=%s: %s", article["id"], cats)
            processed += 1

        except Exception as exc:
            logger.exception(
                "Categorization failed for id=%s: %s", article["id"], exc
            )
            processed += 1

    return processed


def _relabel_pending_batch(pool, stop_event) -> int:
    """Retry AI labeling for articles parked as 'pending' (an earlier call
    failed). Uses the stored text, so nothing is refetched. On success the
    article becomes 'enriched' (or 'filtered' if AI finds no topic); on repeat
    failure its attempt counter is bumped until it hits the retry cap."""
    with pool.connection() as conn:
        articles = get_pending_label_articles(
            conn, AI_RELABEL_LIMIT_PER_RUN, AI_LABEL_MAX_ATTEMPTS
        )

    if not articles:
        return 0

    processed = 0
    for article in articles:
        if stop_event and stop_event.is_set():
            break
        try:
            ai = label_article(
                title=article.get("title"),
                summary=article.get("summary"),
                text=article.get("article_text"),
            )
        except AiLabelError as exc:
            with pool.connection() as conn:
                bump_label_attempt(
                    conn, article_id=article["id"], error=str(exc)
                )
            processed += 1
            continue

        topics = ai["topics"]
        categories_json = json_dump(
            {
                "countries": ai["countries"],
                "sectors": ai["sectors"],
                "groups": ai["actors"],
                "confidence": ai["confidence"],
            }
        )
        with pool.connection() as conn:
            apply_ai_labels(
                conn,
                article_id=article["id"],
                topics_json=json_dump(topics),
                categories_json=categories_json,
                relevant=bool(topics),
                ai_summary=ai.get("summary") or None,
            )
        logger.info(
            "Re-labeled pending id=%s -> %s",
            article["id"],
            "enriched" if topics else "filtered",
        )
        processed += 1

    return processed


# ---------------------------------------------------------------------------
# Continuous runner
# ---------------------------------------------------------------------------


def _gather_loop(
    pool,
    http_client: HttpClient,
    robots: RobotsCache,
    stop_event: threading.Event,
    source_id,
    force: bool,
    browser: BrowserFetcher | None = None,
) -> None:
    """Fetch all due feeds on a fixed interval until stop_event is set.

    This is the pipeline's only serial stage: one thread walks every due
    feed in turn. That is the first thing to parallelize when the source
    count grows large (see ingest_feeds).
    """
    logger.info("Gather loop started")
    last_feed_run: float = 0.0

    while not stop_event.is_set():
        now = time.monotonic()

        feed_due = force or (
            now - last_feed_run >= FEED_FETCH_INTERVAL_SECONDS
        )

        if feed_due:
            try:
                with pool.connection() as conn:
                    if source_id is None:
                        register_feed_endpoints(conn)
                    ingest_feeds(
                        conn,
                        http_client,
                        stop_event,
                        source_id=source_id,
                        force=force,
                        browser=browser,
                    )
                last_feed_run = time.monotonic()
            except Exception:
                logger.exception("Gather loop error (feeds)")

        if stop_event.is_set():
            break

        # Sleep until next feed run, checking stop_event every second
        now = time.monotonic()
        next_feed_in = max(
            0, FEED_FETCH_INTERVAL_SECONDS - (now - last_feed_run)
        )
        sleep_total = int(next_feed_in)
        logger.info("Gather idle — next feed in %ds", int(next_feed_in))
        elapsed = 0
        while elapsed < sleep_total and not stop_event.is_set():
            time.sleep(1)
            elapsed += 1

    logger.info("Gather loop stopped")


def _worker_loop(
    name: str, batch_fn, stop_event: threading.Event, idle_sleep: float = 2.0
) -> None:
    """Drain a queue by calling batch_fn until stop_event is set."""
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
                _last_idle_log = (
                    0.0  # reset so next idle period logs immediately
                )
        except Exception:
            logger.exception("%s batch error", name)
            stop_event.wait(idle_sleep)
    logger.info("%s stopped", name)


def _ioc_feed_loop(pool, stop_event, interval: int) -> None:
    """Poll structured IOC feeds (CISA KEV, abuse.ch, ...) on a fixed interval,
    writing their pre-typed indicators straight into the indicators tables."""
    collectors = build_collectors()
    logger.info("IOC feed loop started (%s collectors)", len(collectors))
    last_run = 0.0
    last_cluster = 0.0
    last_relabel = 0.0
    while not stop_event.is_set():
        now = time.monotonic()
        if last_run == 0.0 or now - last_run >= interval:
            try:
                total = collect_all(pool, collectors)
                logger.info("IOC feeds: %s indicators this cycle", total)
            except Exception:
                logger.exception("IOC feed loop error")
            if CVE_ENRICH_ENABLED:
                try:
                    enrich_cves(pool)
                except Exception:
                    logger.exception("CVE enrichment error")
                # CVSS trickle from NVD (rate-limited; fills in over runs).
                try:
                    enrich_nvd_cvss(pool)
                except Exception:
                    logger.exception("NVD CVSS enrichment error")
            last_run = time.monotonic()
        # Incident clustering on its own (slower) cadence.
        if INCIDENT_CLUSTERING_ENABLED and (
            last_cluster == 0.0
            or now - last_cluster >= INCIDENT_INTERVAL_SECONDS
        ):
            try:
                cluster_incidents(pool)
            except Exception:
                logger.exception("Incident clustering error")
            last_cluster = time.monotonic()
        # Retry AI labeling for parked 'pending' articles on its own cadence.
        if AI_LABELING_ENABLED and (
            last_relabel == 0.0
            or now - last_relabel >= AI_RELABEL_INTERVAL_SECONDS
        ):
            try:
                n = _relabel_pending_batch(pool, stop_event)
                if n:
                    logger.info("Re-labeled %s pending articles", n)
            except Exception:
                logger.exception("Pending re-label error")
            last_relabel = time.monotonic()
        stop_event.wait(min(30, interval))
    logger.info("IOC feed loop stopped")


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
    finally:
        bootstrap_conn.close()

    # One shared pool for every thread. Size it so each worker can hold a
    # connection at once (+4 headroom for the gather thread and short-lived
    # status writes). Raising the worker counts means raising this too.
    pool = ConnectionPool(
        conninfo=DATABASE_DSN,
        min_size=2,
        max_size=ENRICH_WORKERS + CATEGORIZE_WORKERS + 4,
        open=True,
        kwargs={"row_factory": dict_row},
    )

    rate_limiter = DomainRateLimiter(
        MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN,
        overrides=RATE_LIMIT_OVERRIDES,
    )
    http_client = HttpClient(
        timeout=REQUEST_TIMEOUT,
        impersonate=IMPERSONATE,
        rate_limiter=rate_limiter,
    )
    robots = RobotsCache(http_client)

    run_ingest = stage in (None, "ingest")
    run_enrich = stage in (None, "enrich")
    run_categorize = stage in (None, "categorize")
    run_export = STIX_EXPORT_MODE != "none" and stage in (None, "export")

    # Standby browser fallback, shared by the gather thread (blocked feeds)
    # and the enrich workers (blocked/empty articles). Lazy: no browser
    # process starts until the first blocked fetch actually needs it.
    browser = (
        BrowserFetcher(rate_limiter=rate_limiter)
        if (run_ingest or run_enrich)
        else None
    )

    threads: list[threading.Thread] = []

    # --- Gather thread ---
    if run_ingest:
        t = threading.Thread(
            target=_gather_loop,
            args=(
                pool,
                http_client,
                robots,
                stop_event,
                source_id,
                force,
                browser,
            ),
            name="gather",
            daemon=True,
        )
        t.start()
        threads.append(t)

    # --- Structured IOC feed collector thread ---
    if run_ingest and IOC_FEEDS_ENABLED:
        t = threading.Thread(
            target=_ioc_feed_loop,
            args=(pool, stop_event, IOC_FEED_INTERVAL_SECONDS),
            name="ioc-feeds",
            daemon=True,
        )
        t.start()
        threads.append(t)

    # --- Enrich worker threads ---
    # Each worker runs the same batch function; get_pending_articles claims the
    # rows it selects (enrich_claimed_at lease) so batches stay disjoint even
    # while a batch is being processed (see module docstring).
    if run_enrich:
        for i in range(ENRICH_WORKERS):
            t = threading.Thread(
                target=_worker_loop,
                args=(
                    f"enrich-{i}",
                    functools.partial(
                        _enrich_batch,
                        pool,
                        http_client,
                        robots,
                        stop_event,
                        source_id,
                        browser,
                    ),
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
                    functools.partial(
                        _categorize_batch, pool, stop_event, source_id
                    ),
                    stop_event,
                    5.0,
                ),
                name=f"categorize-{i}",
                daemon=True,
            )
            t.start()
            threads.append(t)

    # --- STIX export thread (dormant unless INTEL_STIX_EXPORT_MODE is set) ---
    exporter = build_exporter(STIX_EXPORT_MODE) if run_export else None
    if exporter is not None:
        t = threading.Thread(
            target=_worker_loop,
            args=(
                "export",
                functools.partial(
                    export_pending,
                    pool,
                    exporter,
                    STIX_EXPORT_BATCH,
                    STIX_SKIP_EMPTY,
                ),
                stop_event,
                float(STIX_EXPORT_INTERVAL_SECONDS),
            ),
            name="export",
            daemon=True,
        )
        t.start()
        threads.append(t)

    logger.info(
        "Pipeline running: gather=%s enrich_workers=%s categorize_workers=%s"
        " export=%s",
        run_ingest,
        ENRICH_WORKERS if run_enrich else 0,
        CATEGORIZE_WORKERS if run_categorize else 0,
        STIX_EXPORT_MODE if exporter is not None else "off",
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

    if browser is not None:
        browser.close()
    if exporter is not None:
        exporter.close()

    try:
        with pool.connection() as conn:
            counts = get_counts(conn)
        logger.info("Pipeline stopped: %s", counts)
    except Exception:
        pass

    pool.close()
