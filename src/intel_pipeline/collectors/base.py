"""Base types for structured IOC-feed collectors.

Unlike article sources, these feeds publish already-extracted, labeled IOCs,
so a collector's job is just fetch -> parse -> a list of FeedIoc records. The
worker writes them straight into the indicators / feed_indicators tables.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol


@dataclass
class FeedIoc:
    type: str  # ipv4 ipv6 ipv4-cidr domain url md5 sha1 sha256 cve ...
    value: str
    malware: str | None = None
    threat_type: str | None = None  # c2, payload, phishing, exploited, ...
    confidence: int = 75  # 0-100, the feed's own rating where available
    reference: str | None = None
    tags: list | None = None
    first_seen: datetime | None = None


class FeedCollector(Protocol):
    name: str

    def available(self) -> bool:
        """False when the collector needs config it doesn't have (API key)."""
        ...

    def collect(self) -> list[FeedIoc]: ...
