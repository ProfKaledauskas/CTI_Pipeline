import gzip
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from .utils import normalize_url

logger = logging.getLogger(__name__)

PLAIN_URL_RE = re.compile(r"https?://.*?(?=https?://|$)", re.IGNORECASE)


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


def _extract_plaintext_urls(text: str) -> list[str]:
    found: list[str] = []

    for match in PLAIN_URL_RE.finditer(text):
        candidate = normalize_url(match.group(0).strip())
        if candidate:
            found.append(candidate)

    return list(dict.fromkeys(found))


def _looks_like_sitemap_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return path.endswith(".xml") or path.endswith(".xml.gz") or path.endswith(
        ".gz"
    )


def discover_sitemap_endpoints(http_client, base_url: str) -> list[str]:
    found: list[str] = []

    robots_url = f"{base_url.rstrip('/')}/robots.txt"
    try:
        robots_text = http_client.get_text(robots_url)
        for line in robots_text.splitlines():
            if line.lower().startswith("sitemap:"):
                sitemap_url = line.split(":", 1)[1].strip()
                if sitemap_url:
                    found.append(normalize_url(sitemap_url))
    except Exception:
        pass

    fallback = normalize_url(f"{base_url.rstrip('/')}/sitemap.xml")
    if fallback:
        found.append(fallback)

    return list(dict.fromkeys(found))


def iter_sitemap_urls(
    http_client,
    sitemap_url: str,
    max_urls: int,
) -> list[SitemapItem]:
    results: list[SitemapItem] = []
    pending: list[str] = [normalize_url(sitemap_url)]
    seen_sitemaps: set[str] = set()

    while pending and len(results) < max_urls:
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

        try:
            root = ET.fromstring(xml_text)
        except Exception as exc:
            logger.warning(
                "XML parse failed for sitemap %s, falling back to raw URL "
                "extraction: %s",
                current,
                exc,
            )

            fallback_urls = _extract_plaintext_urls(xml_text)

            for extracted_url in fallback_urls:
                if _looks_like_sitemap_url(extracted_url):
                    if extracted_url not in seen_sitemaps:
                        pending.append(extracted_url)
                else:
                    results.append(
                        SitemapItem(
                            url=extracted_url,
                            lastmod_at=None,
                        )
                    )
                    if len(results) >= max_urls:
                        break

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
                if nested and nested not in seen_sitemaps:
                    pending.append(nested)

        elif root_name == "urlset":
            for node in root:
                if _local_name(node.tag) != "url":
                    continue

                loc = _child_text(node, "loc")
                if not loc:
                    continue

                normalized = normalize_url(urljoin(current, loc))
                if not normalized:
                    continue

                lastmod_at = _parse_datetime(_child_text(node, "lastmod"))
                results.append(
                    SitemapItem(
                        url=normalized,
                        lastmod_at=lastmod_at,
                    )
                )

                if len(results) >= max_urls:
                    break

        else:
            logger.warning(
                "Unexpected sitemap root '%s' for %s, falling back to raw URL "
                "extraction",
                root_name,
                current,
            )

            fallback_urls = _extract_plaintext_urls(xml_text)

            for extracted_url in fallback_urls:
                if _looks_like_sitemap_url(extracted_url):
                    if extracted_url not in seen_sitemaps:
                        pending.append(extracted_url)
                else:
                    results.append(
                        SitemapItem(
                            url=extracted_url,
                            lastmod_at=None,
                        )
                    )
                    if len(results) >= max_urls:
                        break

    return results