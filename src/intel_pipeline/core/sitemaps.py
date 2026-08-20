import gzip
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from ..utils import domain_from_url, is_probably_content_url, normalize_url

logger = logging.getLogger(__name__)

PLAIN_SITEMAP_URL_RE = re.compile(
    r"https?://[^\s<>'\"]+?(?:\.xml(?:\.gz)?|\.gz)(?=https?://|\s|<|$)",
    re.IGNORECASE,
)


@dataclass
class SitemapItem:
    url: str
    lastmod_at: datetime | None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(node: ET.Element, name: str) -> str | None:
    for child in node:
        if _local_name(child.tag) == name and child.text:
            return child.text.strip()
    return None


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None

    candidate = value.strip().replace("Z", "+00:00")

    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)

    return dt


def _decode_sitemap_bytes(body: bytes, url: str) -> str:
    if url.endswith(".gz") or body[:2] == b"\x1f\x8b":
        body = gzip.decompress(body)
    return body.decode("utf-8", errors="replace")


def _extract_plaintext_sitemap_urls(
    text: str,
    allowed_domain: str,
) -> list[str]:
    found: list[str] = []

    for match in PLAIN_SITEMAP_URL_RE.finditer(text):
        candidate = normalize_url(match.group(0).strip())
        if not candidate:
            continue
        if domain_from_url(candidate) != allowed_domain:
            continue
        if not _looks_like_sitemap_url(candidate):
            continue
        found.append(candidate)

    return list(dict.fromkeys(found))


def _looks_like_sitemap_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return (
        path.endswith(".xml")
        or path.endswith(".xml.gz")
        or path.endswith(".gz")
    )


def _looks_like_plaintext_url_sitemap(url: str) -> bool:
    path = urlparse(url).path.lower()
    return path.endswith(".txt") or path.endswith("txt.gz")


def _is_allowed_domain(url: str, allowed_domain: str) -> bool:
    return bool(url) and domain_from_url(url) == allowed_domain


def discover_sitemap_endpoints(http_client, base_url: str) -> list[str]:
    found: list[str] = []
    allowed_domain = domain_from_url(base_url)

    robots_url = f"{base_url.rstrip('/')}/robots.txt"
    try:
        robots_text = http_client.get_text(robots_url)
        for line in robots_text.splitlines():
            if line.lower().startswith("sitemap:"):
                sitemap_url = line.split(":", 1)[1].strip()
                normalized = normalize_url(sitemap_url)
                if normalized and _is_allowed_domain(
                    normalized, allowed_domain
                ):
                    found.append(normalized)
    except Exception:
        pass

    fallback = normalize_url(f"{base_url.rstrip('/')}/sitemap.xml")
    if fallback and _is_allowed_domain(fallback, allowed_domain):
        found.append(fallback)

    return list(dict.fromkeys(found))


def _extract_plaintext_url_items(
    text: str,
    allowed_domain: str,
    limit: int,
) -> list[SitemapItem]:
    found: list[str] = []

    for line in text.splitlines():
        candidate = normalize_url(line.strip())
        if not candidate:
            continue
        if domain_from_url(candidate) != allowed_domain:
            continue
        if not is_probably_content_url(candidate):
            continue
        found.append(candidate)

    deduped = list(dict.fromkeys(found))

    if limit > 0 and len(deduped) > limit:
        deduped = deduped[:limit]

    return [SitemapItem(url=url, lastmod_at=None) for url in deduped]


def iter_sitemap_urls(
    http_client,
    sitemap_url: str,
    max_urls: int,
    max_plaintext_urls_per_sitemap: int = 300,
    min_date: datetime | None = None,
    sitemap_filter_fn=None,
    source_domain: str | None = None,
) -> list[SitemapItem]:
    """Crawl a sitemap (index or urlset) and return article URL items.

    min_date: skip child sitemaps whose <lastmod> is older than this date.
              Sitemaps with no <lastmod> are always fetched (fail open).
    sitemap_filter_fn: optional callable(url, domain) -> reason|None applied
                       to recursively discovered child sitemaps.
    """
    results: list[SitemapItem] = []
    pending: list[str] = [normalize_url(sitemap_url)]
    seen_sitemaps: set[str] = set()
    allowed_domain = domain_from_url(sitemap_url)
    unlimited = max_urls <= 0

    while pending and (unlimited or len(results) < max_urls):
        current = pending.pop(0)
        if not current or current in seen_sitemaps:
            continue

        seen_sitemaps.add(current)

        try:
            body = http_client.get_bytes(current)
            xml_text = _decode_sitemap_bytes(body, current)
        except Exception as exc:
            logger.warning("Failed to fetch sitemap %s: %s", current, exc)
            continue

        if (
            "<title>Just a moment</title>" in xml_text[:2000]
            or "awswaf" in xml_text[:2000]
            or "challenge-container" in xml_text[:2000]
        ):
            logger.warning(
                "Bot/WAF challenge returned instead of sitemap %s, skipping",
                current,
            )
            continue

        try:
            root = ET.fromstring(xml_text)
        except Exception as exc:
            remaining = (
                (max_urls - len(results))
                if not unlimited
                else max_plaintext_urls_per_sitemap
            )

            if not unlimited and remaining <= 0:
                break

            if _looks_like_plaintext_url_sitemap(current):
                plain_limit = (
                    remaining
                    if max_plaintext_urls_per_sitemap <= 0
                    else min(remaining, max_plaintext_urls_per_sitemap)
                )
                plaintext_items = _extract_plaintext_url_items(
                    xml_text,
                    allowed_domain,
                    plain_limit,
                )
                if plaintext_items:
                    logger.warning(
                        "XML parse failed for sitemap %s, recovered %s "
                        "content URLs from plaintext sitemap response",
                        current,
                        len(plaintext_items),
                    )
                    results.extend(plaintext_items)
                    continue

            fallback_sitemaps = _extract_plaintext_sitemap_urls(
                xml_text, allowed_domain
            )

            if fallback_sitemaps:
                logger.warning(
                    "XML parse failed for sitemap %s, recovered %s nested "
                    "sitemap URLs from plaintext response",
                    current,
                    len(fallback_sitemaps),
                )
                for nested in fallback_sitemaps:
                    if nested not in seen_sitemaps:
                        pending.append(nested)
                continue

            logger.warning(
                "XML parse failed for sitemap %s, skipping: %s", current, exc
            )
            continue

        root_name = _local_name(root.tag)

        if root_name == "sitemapindex":
            for node in root:
                if _local_name(node.tag) != "sitemap":
                    continue
                loc = _child_text(node, "loc")
                if not loc:
                    continue
                nested = normalize_url(urljoin(current, loc))
                if not nested or domain_from_url(nested) != allowed_domain:
                    continue
                if nested in seen_sitemaps:
                    continue

                # Skip child sitemaps older than min_date when lastmod
                # is present
                if min_date is not None:
                    lastmod = _parse_datetime(_child_text(node, "lastmod"))
                    if lastmod is not None and lastmod < min_date:
                        logger.debug(
                            "Skipping stale child sitemap %s"
                            " (lastmod=%s < min_date=%s)",
                            nested,
                            lastmod.date(),
                            min_date.date(),
                        )
                        continue

                # Apply domain-specific sitemap filter on recursively
                # found children
                if sitemap_filter_fn is not None:
                    reason = sitemap_filter_fn(nested, source_domain)
                    if reason:
                        logger.debug(
                            "Skipping child sitemap %s: %s", nested, reason
                        )
                        continue

                pending.append(nested)

        elif root_name == "urlset":
            for node in root:
                if _local_name(node.tag) != "url":
                    continue
                loc = _child_text(node, "loc")
                if not loc:
                    continue
                normalized = normalize_url(urljoin(current, loc))
                if (
                    not normalized
                    or domain_from_url(normalized) != allowed_domain
                ):
                    continue
                lastmod_at = _parse_datetime(_child_text(node, "lastmod"))

                # Skip articles whose lastmod is before min_date
                if (
                    min_date is not None
                    and lastmod_at is not None
                    and lastmod_at < min_date
                ):
                    continue

                results.append(
                    SitemapItem(url=normalized, lastmod_at=lastmod_at)
                )
                if not unlimited and len(results) >= max_urls:
                    break

        else:
            fallback_sitemaps = _extract_plaintext_sitemap_urls(
                xml_text, allowed_domain
            )
            if fallback_sitemaps:
                logger.warning(
                    "Unexpected sitemap root '%s' for %s,"
                    " recovered %s nested sitemap URLs",
                    root_name,
                    current,
                    len(fallback_sitemaps),
                )
                for nested in fallback_sitemaps:
                    if nested not in seen_sitemaps:
                        pending.append(nested)
                continue
            logger.warning(
                "Unexpected sitemap root '%s' for %s, skipping",
                root_name,
                current,
            )

    return results
