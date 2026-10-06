"""Continuous threat-intelligence pipeline: gather → enrich (AI-labeled).

Concurrency model (all plain threads, no asyncio)
-------------------------------------------------
Every stage is a long-lived daemon thread sharing one Postgres connection pool,
one HTTP client and one (lazy) browser fallback:

1. Gather (1 thread, ``_gather_loop``): every FEED_FETCH_INTERVAL_SECONDS
   it fetches every due feed *serially* and writes newly discovered
   articles as ``status='discovered'``. This is the only serial stage.

2. Enrich (ENRICH_WORKERS threads, ``_enrich_batch``): download each
   article, extract text/indicators, dedupe, then label it with one AI call
   (topics = the relevance gate, plus sectors/countries/actors/confidence).
   I/O-bound (network), so threads run in parallel despite the GIL.

3. Periodic jobs (1 thread, ``_periodic_loop``): structured IOC feeds, CVE
   enrichment, incident clustering and the re-label pass for articles whose
   AI call failed — each on its own interval.

4. Export (1 thread, optional): ships enriched articles as STIX bundles.

Enrich workers pull work from the ``articles`` table with
``SELECT ... FOR UPDATE SKIP LOCKED``. Because that row lock is released as
soon as the batch is fetched (long before the slow per-article work
finishes), each batch is also *claimed* by stamping ``enrich_claimed_at`` in
the same statement (see ``get_pending_articles``), so other workers skip
in-flight rows. A worker hands back whatever it has not started when it is
stopped or has used half its lease, so a claim never expires mid-batch. That
makes the workers a self-balancing job queue: add threads (or even a second
process against the same DB) and throughput scales without extra
coordination.

Scaling knobs: INTEL_ENRICH_WORKERS, INTEL_ENRICH_BATCH_SIZE.
"""

import functools
import logging
import threading
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from typing import NamedTuple

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from ..analysis import (
    article_filter_reason,
    extract_iocs,
    extract_outbound_links,
    indicators_to_blob,
)
from ..analysis.ai_labeler import AiLabelError, ai_categories, label_article
from ..analysis.incidents import cluster_incidents
from ..collectors import build_collectors, collect_all
from ..config import (
    AI_LABEL_MAX_ATTEMPTS,
    AI_RELABEL_INTERVAL_SECONDS,
    AI_RELABEL_LIMIT_PER_RUN,
    CVE_ENRICH_ENABLED,
    DATABASE_DSN,
    ENRICH_BATCH_SIZE,
    ENRICH_CLAIM_LEASE_SECONDS,
    ENRICH_WORKERS,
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
    OPENROUTER_API_KEY,
    PIPELINE_STAGES,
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
    init_db,
    list_endpoints_due,
    mark_article_duplicate,
    mark_article_enriched,
    mark_article_error,
    mark_article_filtered,
    mark_article_outdated,
    mark_article_pending_label,
    mark_endpoint_error,
    mark_endpoint_success,
    release_enrich_claims,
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


def _fetch_with_browser_fallback(
    url: str,
    browser: BrowserFetcher | None,
    plain_fetch: Callable[[str], str | bytes],
    browser_fetch: Callable[[str], str | bytes],
    challenge_text: Callable[[str | bytes], str],
    what: str,
) -> tuple[str | bytes, bool]:
    """Fetch ``url`` with the plain client, escalating to the browser when it
    is bot-walled (403/429/503), hits a recoverable transport error
    (TLS/connection), or is handed a challenge page. Domains that needed the
    browser go straight to it next time. Returns (content, via_browser)."""
    browser_ok = browser is not None and browser.enabled
    domain = domain_from_url(url)

    if browser_ok and browser.prefers_browser(domain):
        return browser_fetch(url), True

    try:
        content = plain_fetch(url)
    except HttpError as exc:
        if not browser_ok or exc.status not in BROWSER_FALLBACK_STATUSES:
            raise
        logger.info(
            "%s blocked (HTTP %s) — retrying with browser: %s",
            what,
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
            "%s transport error (curl %s) — retrying with browser: %s",
            what,
            exc.curl_code,
            url,
        )
    else:
        if not (browser_ok and looks_like_challenge(challenge_text(content))):
            return content, False
        logger.info(
            "%s challenge page detected — browser retry: %s", what, url
        )

    content = browser_fetch(url)
    browser.remember_domain(domain)
    return content, True


def _fetch_article_html(
    http_client: HttpClient,
    browser: BrowserFetcher | None,
    url: str,
) -> tuple[str, bool]:
    """Fetch article HTML. Returns (html, fetched_via_browser)."""
    return _fetch_with_browser_fallback(
        url,
        browser,
        http_client.get_text,
        lambda u: browser.get_text(u),
        lambda html: html,
        "Article",
    )


def _fetch_feed_bytes(
    http_client: HttpClient,
    browser: BrowserFetcher | None,
    url: str,
) -> bytes:
    """Fetch raw feed bytes. Reddit feeds go through the OAuth API instead
    (unauthenticated .rss is blocked)."""
    if domain_from_url(url) == "reddit.com":
        reddit = get_reddit_client()
        if reddit is not None:
            return reddit.get_feed_bytes(url)
        # No OAuth app (Reddit froze self-serve app creation) — fall back to
        # an honest plain .rss fetch, the way OpenCTI's connector does. This
        # lane is rate-limited, not hard-blocked, so honor the reddit.com
        # spacing override before firing (all 9 subreddits share the domain).
        http_client.rate_limiter.wait(url)
        return fetch_rss_plain(url)

    content, _ = _fetch_with_browser_fallback(
        url,
        browser,
        http_client.get_bytes,
        lambda u: browser.get_bytes(u),
        lambda raw: raw[:100_000].decode("utf-8", "ignore"),
        "Feed",
    )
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


def _store_article(pool, mark, fields: dict, source_id, iocs, **extra) -> None:
    """Write a fetched article through ``mark`` (enriched / pending) and link
    its IOCs into the normalized indicators tables, on one connection."""
    with pool.connection() as conn:
        mark(conn, **fields, **extra)
        upsert_article_indicators(
            conn,
            fields["article_id"],
            source_id,
            iocs,
            seen_at=fields["published_at"],
        )


def _enrich_batch(
    pool,
    http_client: HttpClient,
    robots: RobotsCache,
    stop_event,
    source_id,
    browser: BrowserFetcher | None = None,
) -> int:
    """Claim a batch of articles, enrich them, return count processed."""
    with pool.connection() as conn:
        articles = get_pending_articles(
            conn,
            ENRICH_BATCH_SIZE,
            source_id=source_id,
            claim_lease_seconds=ENRICH_CLAIM_LEASE_SECONDS,
        )

    if not articles:
        return 0

    claimed_at = time.monotonic()
    source_domain_cache: dict[int, str] = {}
    processed = 0

    for index, article in enumerate(articles):
        # Hand unstarted rows back rather than let the claim lapse under us
        # (another worker would then re-fetch them) or sit out a stop.
        out_of_lease = (
            time.monotonic() - claimed_at > ENRICH_CLAIM_LEASE_SECONDS / 2
        )
        if out_of_lease or (stop_event and stop_event.is_set()):
            unstarted = [a["id"] for a in articles[index:]]
            with pool.connection() as conn:
                release_enrich_claims(conn, unstarted)
            logger.info("Released %s unstarted claims", len(unstarted))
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

            # Labeling + relevance boundary: one AI call returns topics,
            # sectors, countries, actors and confidence. If it fails, the
            # extraction is stored and the article parked as 'pending' for
            # the periodic re-label pass (no refetch needed).
            article_title = extracted.title or article.get("title")
            fields = {
                "article_id": article["id"],
                "canonical_url": extracted.canonical_url,
                "title": article_title,
                "published_at": resolved_date,
                "article_text": text,
                "content_hash": content_hash,
                "indicators_json": json_dump(indicators_to_blob(iocs)),
                "outbound_links_json": json_dump(outbound_links),
                "simhash_bands": bands,
            }
            try:
                labels = label_article(
                    title=article_title,
                    summary=article.get("summary"),
                    text=text,
                )
            except AiLabelError as exc:
                _store_article(
                    pool,
                    mark_article_pending_label,
                    fields,
                    article.get("source_id"),
                    iocs,
                    error=str(exc),
                )
                logger.warning(
                    "AI label failed, parked pending id=%s: %s",
                    article["id"],
                    exc,
                )
                processed += 1
                continue

            if not labels["topics"]:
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

            _store_article(
                pool,
                mark_article_enriched,
                fields,
                article.get("source_id"),
                iocs,
                topics_json=json_dump(labels["topics"]),
                categories_json=json_dump(ai_categories(labels)),
                ai_summary=labels["summary"] or None,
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


def _relabel_pending_batch(pool, stop_event) -> int:
    """Retry AI labeling for articles parked as 'pending' (an earlier call
    failed). Uses the stored text, so nothing is refetched. On success the
    article becomes 'enriched' (or 'filtered' if AI finds no topic); on repeat
    failure its attempt counter is bumped until it hits the retry cap."""
    with pool.connection() as conn:
        articles = get_pending_label_articles(
            conn, AI_RELABEL_LIMIT_PER_RUN, AI_LABEL_MAX_ATTEMPTS
        )

    processed = 0
    for article in articles:
        if stop_event.is_set():
            break
        try:
            labels = label_article(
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

        topics = labels["topics"]
        with pool.connection() as conn:
            apply_ai_labels(
                conn,
                article_id=article["id"],
                topics_json=json_dump(topics),
                categories_json=json_dump(ai_categories(labels)),
                relevant=bool(topics),
                ai_summary=labels["summary"] or None,
            )
        logger.info(
            "Re-labeled pending id=%s -> %s",
            article["id"],
            "enriched" if topics else "filtered",
        )
        processed += 1

    if processed:
        logger.info("Re-labeled %s pending articles", processed)
    return processed


# ---------------------------------------------------------------------------
# Continuous runner
# ---------------------------------------------------------------------------


def _gather_loop(
    pool,
    http_client: HttpClient,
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
        if force or (
            time.monotonic() - last_feed_run >= FEED_FETCH_INTERVAL_SECONDS
        ):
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

        next_feed_in = max(
            0.0,
            FEED_FETCH_INTERVAL_SECONDS - (time.monotonic() - last_feed_run),
        )
        if stop_event.is_set():
            break
        logger.info("Gather idle — next feed in %ds", int(next_feed_in))
        stop_event.wait(next_feed_in)

    logger.info("Gather loop stopped")


def _worker_loop(
    name: str, batch_fn, stop_event: threading.Event, idle_sleep: float = 2.0
) -> None:
    """Drain a queue by calling batch_fn until stop_event is set."""
    logger.info("%s started", name)
    while not stop_event.is_set():
        try:
            if batch_fn() == 0:
                stop_event.wait(idle_sleep)
        except Exception:
            logger.exception("%s batch error", name)
            stop_event.wait(idle_sleep)
    logger.info("%s stopped", name)


class _PeriodicJob(NamedTuple):
    name: str
    interval_seconds: float
    run: Callable[[], object]


def _periodic_loop(
    jobs: list[_PeriodicJob], stop_event: threading.Event
) -> None:
    """Run each job on its own interval (the first run is immediate) until
    stop_event is set. Jobs run one after another on this thread, in list
    order; a failure is logged and retried at the job's next interval."""
    logger.info("Periodic jobs started: %s", ", ".join(j.name for j in jobs))
    next_due = {job.name: 0.0 for job in jobs}
    while not stop_event.is_set():
        for job in jobs:
            if stop_event.is_set():
                break
            if time.monotonic() < next_due[job.name]:
                continue
            try:
                job.run()
            except Exception:
                logger.exception("Periodic job failed: %s", job.name)
            next_due[job.name] = time.monotonic() + job.interval_seconds
        soonest = min(next_due.values()) - time.monotonic()
        stop_event.wait(min(30.0, max(1.0, soonest)))
    logger.info("Periodic jobs stopped")


def _periodic_jobs(
    pool, stop_event, run_ingest: bool, run_enrich: bool
) -> list[_PeriodicJob]:
    """The periodic jobs that apply to the selected stages. IOC feeds run
    first so CVE enrichment sees freshly collected KEV entries."""
    jobs: list[_PeriodicJob] = []
    if run_ingest and IOC_FEEDS_ENABLED:
        collectors = build_collectors()

        def collect_ioc_feeds() -> None:
            total = collect_all(pool, collectors)
            logger.info("IOC feeds: %s indicators this cycle", total)

        jobs.append(
            _PeriodicJob(
                "ioc-feeds", IOC_FEED_INTERVAL_SECONDS, collect_ioc_feeds
            )
        )
    if CVE_ENRICH_ENABLED:
        jobs.append(
            _PeriodicJob(
                "cve-epss",
                IOC_FEED_INTERVAL_SECONDS,
                functools.partial(enrich_cves, pool),
            )
        )
        # CVSS trickle from NVD (rate-limited; fills in over runs).
        jobs.append(
            _PeriodicJob(
                "cve-cvss",
                IOC_FEED_INTERVAL_SECONDS,
                functools.partial(enrich_nvd_cvss, pool),
            )
        )
    if run_enrich:
        if INCIDENT_CLUSTERING_ENABLED:
            jobs.append(
                _PeriodicJob(
                    "incident-clustering",
                    INCIDENT_INTERVAL_SECONDS,
                    functools.partial(cluster_incidents, pool),
                )
            )
        jobs.append(
            _PeriodicJob(
                "ai-relabel",
                AI_RELABEL_INTERVAL_SECONDS,
                functools.partial(_relabel_pending_batch, pool, stop_event),
            )
        )
    return jobs


def _start_thread(threads: list, name: str, target, *args) -> None:
    t = threading.Thread(target=target, args=args, name=name, daemon=True)
    t.start()
    threads.append(t)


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

    stage: None = everything, or one of PIPELINE_STAGES ("ingest" = gather +
    IOC feeds, "enrich" = enrichment + clustering + re-labeling, "export" =
    STIX export only).
    """
    if stage is not None and stage not in PIPELINE_STAGES:
        raise ValueError(f"unknown pipeline stage: {stage!r}")
    run_ingest = stage in (None, "ingest")
    run_enrich = stage in (None, "enrich")
    run_export = STIX_EXPORT_MODE != "none" and stage in (None, "export")

    if run_enrich and not OPENROUTER_API_KEY:
        raise RuntimeError(
            "OPENROUTER_API_KEY is not set — articles are labeled by the AI,"
            " so enrichment cannot run without it"
        )

    if stop_event is None:
        stop_event = threading.Event()

    # Bootstrap: init schema and register sources on a plain connection first
    bootstrap_conn = get_connection(DATABASE_DSN)
    try:
        init_db(bootstrap_conn)
        if run_ingest and source_id is None:
            register_feed_endpoints(bootstrap_conn)
    finally:
        bootstrap_conn.close()

    # One shared pool for every thread: a connection per enrich worker, plus
    # headroom for the gather, periodic-jobs and export threads.
    pool = ConnectionPool(
        conninfo=DATABASE_DSN,
        min_size=2,
        max_size=ENRICH_WORKERS + 4,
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

    # Standby browser fallback, shared by the gather thread (blocked feeds)
    # and the enrich workers (blocked/empty articles). Lazy: no browser
    # process starts until the first blocked fetch actually needs it.
    browser = (
        BrowserFetcher(rate_limiter=rate_limiter)
        if (run_ingest or run_enrich)
        else None
    )

    threads: list[threading.Thread] = []

    if run_ingest:
        _start_thread(
            threads,
            "gather",
            _gather_loop,
            pool,
            http_client,
            stop_event,
            source_id,
            force,
            browser,
        )

    # Each worker runs the same batch function; get_pending_articles claims
    # the rows it selects (enrich_claimed_at lease) so batches stay disjoint
    # even while a batch is being processed (see module docstring).
    if run_enrich:
        robots = RobotsCache(http_client)
        for i in range(ENRICH_WORKERS):
            _start_thread(
                threads,
                f"enrich-{i}",
                _worker_loop,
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
            )

    jobs = _periodic_jobs(pool, stop_event, run_ingest, run_enrich)
    if jobs:
        _start_thread(threads, "periodic", _periodic_loop, jobs, stop_event)

    # STIX export thread (dormant unless INTEL_STIX_EXPORT_MODE is set).
    exporter = build_exporter(STIX_EXPORT_MODE) if run_export else None
    if exporter is not None:
        _start_thread(
            threads,
            "export",
            _worker_loop,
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
        )

    logger.info(
        "Pipeline running: gather=%s enrich_workers=%s periodic=[%s]"
        " export=%s",
        run_ingest,
        ENRICH_WORKERS if run_enrich else 0,
        ", ".join(j.name for j in jobs),
        STIX_EXPORT_MODE if exporter is not None else "off",
    )

    # Block until stop is requested, then wait for all threads to exit
    try:
        while not stop_event.wait(1):
            pass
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
            logger.info("Pipeline stopped: %s", get_counts(conn))
    except Exception:
        logger.warning("Could not read final article counts", exc_info=True)

    pool.close()
