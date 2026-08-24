"""Run the IOC-feed collectors and write their indicators to the DB."""

import logging

from ..db import upsert_feed_indicators
from .base import FeedCollector

logger = logging.getLogger(__name__)


def collect_all(pool, collectors: list[FeedCollector]) -> int:
    """Fetch every available collector once; return total IOCs written."""
    total = 0
    for collector in collectors:
        if not collector.available():
            logger.info(
                "IOC feed %s skipped (needs config, e.g. an API key)",
                collector.name,
            )
            continue
        try:
            iocs = collector.collect()
            with pool.connection() as conn:
                written = upsert_feed_indicators(conn, collector.name, iocs)
            total += written
            logger.info("IOC feed %s: %s indicators", collector.name, written)
        except Exception:
            logger.exception("IOC feed %s failed", collector.name)
    return total
