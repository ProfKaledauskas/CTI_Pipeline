from dataclasses import dataclass
from datetime import datetime, timezone

import feedparser

from ..utils import normalize_url


@dataclass
class FeedItem:
    url: str
    title: str | None
    summary: str | None
    published_at: datetime | None


@dataclass
class FeedParseResult:
    site_url: str | None
    site_title: str | None
    items: list[FeedItem]


def _to_datetime(struct_time_obj) -> datetime | None:
    if not struct_time_obj:
        return None

    return datetime(
        struct_time_obj.tm_year,
        struct_time_obj.tm_mon,
        struct_time_obj.tm_mday,
        struct_time_obj.tm_hour,
        struct_time_obj.tm_min,
        struct_time_obj.tm_sec,
        tzinfo=timezone.utc,
    )


def parse_feed(content: bytes) -> FeedParseResult:
    parsed = feedparser.parse(content)

    site_url = normalize_url(parsed.feed.get("link", "")) or None
    site_title = (parsed.feed.get("title") or "").strip() or None

    items: list[FeedItem] = []

    for entry in parsed.entries:
        url = normalize_url(entry.get("link", ""))
        if not url:
            continue

        published_at = _to_datetime(
            entry.get("published_parsed") or entry.get("updated_parsed")
        )

        title = (entry.get("title") or "").strip() or None
        summary = (
            entry.get("summary")
            or entry.get("description")
            or ""
        ).strip() or None

        items.append(
            FeedItem(
                url=url,
                title=title,
                summary=summary,
                published_at=published_at,
            )
        )

    return FeedParseResult(
        site_url=site_url,
        site_title=site_title,
        items=items,
    )
