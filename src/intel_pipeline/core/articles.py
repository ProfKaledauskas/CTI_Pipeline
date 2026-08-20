from dataclasses import dataclass
from datetime import datetime, timezone

import trafilatura

from ..utils import normalize_url


@dataclass
class ArticleExtractionResult:
    text: str | None
    title: str | None
    canonical_url: str | None
    published_at: datetime | None


def _parse_metadata_date(value: str | None) -> datetime | None:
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


def extract_article(html: str, url: str) -> ArticleExtractionResult:
    metadata = trafilatura.extract_metadata(html, default_url=url)

    common_kwargs = dict(
        url=url,
        include_comments=False,
        include_images=False,
        include_links=False,
    )
    text = trafilatura.extract(html, favor_precision=True, **common_kwargs)
    if not text or len(text.strip()) < 200:
        fallback = trafilatura.extract(html, **common_kwargs)
        if fallback and len(fallback.strip()) > len((text or "").strip()):
            text = fallback
    if not text or len(text.strip()) < 200:
        fallback = trafilatura.extract(
            html, favor_recall=True, **common_kwargs
        )
        if fallback and len(fallback.strip()) > len((text or "").strip()):
            text = fallback

    title = getattr(metadata, "title", None) if metadata else None
    canonical_url = getattr(metadata, "url", None) if metadata else None
    published_at = _parse_metadata_date(
        getattr(metadata, "date", None) if metadata else None
    )

    if canonical_url:
        canonical_url = normalize_url(canonical_url)

    return ArticleExtractionResult(
        text=text,
        title=title,
        canonical_url=canonical_url,
        published_at=published_at,
    )
