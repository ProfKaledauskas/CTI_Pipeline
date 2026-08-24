"""Export worker: the pipeline's final stage. Selects enriched articles that
haven't been exported, builds a STIX bundle per article (confidence boosted by
cross-source corroboration), sends it to the configured Exporter, and records
the outcome on articles.opencti_status.
"""

import logging

from ..config import STIX_EXPORT_DIR
from ..db import (
    get_article_indicators,
    get_articles_for_export,
    get_indicator_stats,
    mark_article_exported,
)
from ..stix_export import article_to_bundle
from .base import Exporter
from .file_exporter import FileExporter
from .opencti_exporter import OpenCtiExporter

logger = logging.getLogger(__name__)

# STIX object types that make a Report worth exporting (vs. an empty stub).
_MEANINGFUL = {
    "indicator",
    "vulnerability",
    "intrusion-set",
    "attack-pattern",
    "location",
}


def build_exporter(mode: str) -> Exporter | None:
    if mode == "file":
        return FileExporter(STIX_EXPORT_DIR)
    if mode == "opencti":
        return OpenCtiExporter()
    return None  # "none" / disabled


def _rich_iocs(conn, article_id: int) -> list[dict]:
    """IOC records for an article, confidence boosted when the same IOC has
    been seen across multiple sources (corroboration)."""
    records = get_article_indicators(conn, article_id)
    for rec in records:
        stats = get_indicator_stats(conn, rec["type"], rec["value"])
        extra_sources = max(0, (stats["source_count"] if stats else 1) - 1)
        rec["confidence"] = min(100, rec["confidence"] + extra_sources * 5)
    return records


def _has_content(bundle) -> bool:
    return any(o.type in _MEANINGFUL for o in bundle.objects)


def export_pending(
    pool, exporter: Exporter, limit: int, skip_empty: bool = True
) -> int:
    """Export one batch of pending articles. Returns the count processed."""
    with pool.connection() as conn:
        articles = get_articles_for_export(conn, limit)
    if not articles:
        return 0

    processed = 0
    for article in articles:
        try:
            with pool.connection() as conn:
                article["iocs"] = _rich_iocs(conn, article["id"])
            bundle = article_to_bundle(article)

            if skip_empty and not _has_content(bundle):
                status, report_id, error = "skipped", None, None
            else:
                result = exporter.export(bundle, article["id"])
                status = result.status
                report_id = result.report_id
                error = result.error

            with pool.connection() as conn:
                mark_article_exported(
                    conn, article["id"], status, report_id, error
                )
        except Exception as exc:
            logger.exception("Export failed for article %s", article["id"])
            with pool.connection() as conn:
                mark_article_exported(
                    conn, article["id"], "error", None, str(exc)
                )
        processed += 1
    return processed
