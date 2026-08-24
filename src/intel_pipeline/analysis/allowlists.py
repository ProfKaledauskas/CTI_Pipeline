"""Validation/allowlist layer that filters false-positive IOCs.

Broad extractors (iocsearcher) have high recall, so most of the hardening
lives here: dropping reserved/private IPs, version numbers that look like
IPs, and domains/emails that are cited infrastructure rather than indicators.
"""

import ipaddress
import re
from functools import lru_cache
from pathlib import Path

from ..config import ALLOWLIST_DOMAINS_FILE, FEED_FILE
from ..utils import domain_from_url, load_nonempty_lines

# Version strings ("fixed in 6.8.0.0") are valid dotted-quads that neither
# iocsearcher nor iocextract can tell from an IP without context. The keyword
# must sit immediately before the number (a tight window), so a version
# mention in a prior sentence doesn't suppress a real nearby IP.
_VERSION_CONTEXT = re.compile(
    r"(?:version|versions|prior to|release|build|patch|fixed in|upgrade|"
    r"\bv)\s*$",
    re.IGNORECASE,
)


# Well-known benign public IPs (DNS resolvers, etc.) that pepper articles as
# examples but are never the indicator of interest.
BENIGN_IPS: frozenset[str] = frozenset(
    {
        "8.8.8.8",
        "8.8.4.4",  # Google DNS
        "1.1.1.1",
        "1.0.0.1",  # Cloudflare DNS
        "9.9.9.9",
        "149.112.112.112",  # Quad9
        "208.67.222.222",
        "208.67.220.220",  # OpenDNS
        "4.2.2.1",
        "4.2.2.2",  # Level3
        "8.8.8.0",
        "192.0.2.1",  # TEST-NET example
    }
)


def is_reserved_ip(value: str) -> bool:
    """True for private/reserved/loopback/benign — not a real indicator."""
    if value in BENIGN_IPS:
        return True
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_reserved
        or ip.is_loopback
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_link_local
    )


def looks_like_version(text: str, value: str) -> bool:
    """True when every occurrence of value sits in a version-number context."""
    occurrences = [m.start() for m in re.finditer(re.escape(value), text)]
    if not occurrences:
        return False
    for start in occurrences:
        preceding = text[max(0, start - 16) : start]
        if not _VERSION_CONTEXT.search(preceding):
            return False  # at least one real, non-version mention
    return True


@lru_cache(maxsize=1)
def benign_domains() -> frozenset[str]:
    """Curated benign domains + every tracked feed source domain."""
    domains: set[str] = set()
    path = Path(ALLOWLIST_DOMAINS_FILE)
    if path.exists():
        for line in load_nonempty_lines(path):
            domains.add(line.strip().lower().removeprefix("www."))
    feed_file = Path(FEED_FILE)
    if feed_file.exists():
        for line in load_nonempty_lines(feed_file):
            d = domain_from_url(line)
            if d:
                domains.add(d)
    return frozenset(domains)


def is_benign_domain(domain: str, source_domain: str | None = None) -> bool:
    """True for the article's own source or an allowlisted/parent domain."""
    d = (domain or "").lower().removeprefix("www.")
    if not d:
        return True
    if source_domain and d == source_domain.lower().removeprefix("www."):
        return True
    allow = benign_domains()
    parts = d.split(".")
    # match the domain and any of its parent domains (sub.foo.com -> foo.com)
    for i in range(len(parts) - 1):
        if ".".join(parts[i:]) in allow:
            return True
    return False


def is_benign_email(email: str, source_domain: str | None = None) -> bool:
    """True for emails on benign/source domains (author, vendor contact)."""
    _, _, domain = (email or "").rpartition("@")
    return is_benign_domain(domain, source_domain)
