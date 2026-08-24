"""Structured IOC-feed collectors — pre-typed, labeled indicators that skip
article enrichment and land straight in the indicators tables."""

from .base import FeedCollector, FeedIoc
from .feeds import (
    CisaKevCollector,
    FeodoTrackerCollector,
    SpamhausDropCollector,
    ThreatFoxCollector,
    UrlHausCollector,
)
from .worker import collect_all

# All collectors; abuse.ch ones gate themselves on the Auth-Key at run time.
ALL_COLLECTORS = [
    CisaKevCollector,
    SpamhausDropCollector,
    FeodoTrackerCollector,
    ThreatFoxCollector,
    UrlHausCollector,
]


def build_collectors() -> list[FeedCollector]:
    return [cls() for cls in ALL_COLLECTORS]


__all__ = [
    "FeedCollector",
    "FeedIoc",
    "build_collectors",
    "collect_all",
]
