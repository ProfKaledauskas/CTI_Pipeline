"""IOC extraction via iocsearcher, hardened by the allowlist layer.

iocsearcher gives broad, correctly-typed extraction (domains, TTPs, crypto
wallets, typed hashes, defanged IOCs). The false positives it can't avoid on
its own — reserved IPs, version numbers that look like IPs, and cited/benign
domains — are filtered here (see ``allowlists``).

Output keys (all lists; ``crypto``/``handles`` are {kind, value} dicts):
    cves ips emails hashes domains urls ttps crypto registry onion handles
"""

import logging
import threading

from ..config import INDICATOR_SOCIAL_HANDLES
from ..utils import domain_from_url
from .allowlists import (
    is_benign_domain,
    is_benign_email,
    is_reserved_ip,
    looks_like_version,
)

logger = logging.getLogger(__name__)

_KEYS = (
    "cves",
    "ips",
    "emails",
    "hashes",
    "domains",
    "urls",
    "ttps",
    "crypto",
    "registry",
    "onion",
    "handles",
)

_HASH_TYPES = {"md5", "sha1", "sha256", "sha512"}
_CRYPTO_TYPES = {
    "bitcoin",
    "bitcoincash",
    "ethereum",
    "monero",
    "zcash",
    "litecoin",
    "dashcoin",
    "dogecoin",
    "ripple",
    "cardano",
    "stellar",
    "tezos",
    "tron",
    "solana",
}
_HANDLE_TYPES = {
    "facebookHandle",
    "githubHandle",
    "twitterHandle",
    "instagramHandle",
    "linkedinHandle",
    "telegramHandle",
    "pinterestHandle",
    "youtubeHandle",
    "youtubeChannel",
    "tox",
}

_searcher = None
_searcher_lock = threading.Lock()


def _get_searcher():
    # Searcher() reads TLD/pattern data on init, so build one shared instance.
    global _searcher
    if _searcher is None:
        with _searcher_lock:
            if _searcher is None:
                from iocsearcher.searcher import Searcher

                _searcher = Searcher()
    return _searcher


def empty_indicators() -> dict:
    return {key: [] for key in _KEYS}


def extract_indicators(text: str, source_domain: str | None = None) -> dict:
    result = empty_indicators()
    if not text:
        return result

    sets: dict[str, set] = {
        k: set()
        for k in (
            "cves",
            "ips",
            "emails",
            "hashes",
            "domains",
            "urls",
            "ttps",
            "registry",
            "onion",
        )
    }
    crypto: list[dict] = []
    handles: list[dict] = []
    seen_crypto: set[tuple] = set()

    for ioc in _get_searcher().search_data(text):
        kind, value = ioc.name, ioc.value

        if kind in ("ip4", "ip6"):
            if is_reserved_ip(value) or looks_like_version(text, value):
                continue
            sets["ips"].add(value)
        elif kind in _HASH_TYPES:
            sets["hashes"].add(value.lower())
        elif kind == "email":
            if not is_benign_email(value, source_domain):
                sets["emails"].add(value.lower())
        elif kind == "fqdn":
            if not is_benign_domain(value, source_domain):
                sets["domains"].add(value.lower())
        elif kind == "url":
            if not is_benign_domain(domain_from_url(value), source_domain):
                sets["urls"].add(value)
        elif kind == "cve":
            sets["cves"].add(value.upper())
        elif kind == "ttp":
            sets["ttps"].add(value.upper())
        elif kind == "registry":
            sets["registry"].add(value)
        elif kind == "onionAddress":
            sets["onion"].add(value.lower())
        elif kind in _CRYPTO_TYPES:
            key = (kind, value)
            if key not in seen_crypto:
                seen_crypto.add(key)
                crypto.append({"kind": kind, "value": value})
        elif kind in _HANDLE_TYPES and INDICATOR_SOCIAL_HANDLES:
            handles.append({"kind": kind, "value": value})
        # everything else (uuid, phone, iban, ...) is dropped as noise

    for key, values in sets.items():
        result[key] = sorted(values)
    result["crypto"] = crypto
    result["handles"] = handles
    return result
