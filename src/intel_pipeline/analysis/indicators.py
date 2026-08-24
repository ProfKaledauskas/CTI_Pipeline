"""IOC extraction via iocsearcher, hardened by the allowlist layer.

``extract_iocs`` returns rich records ({type, value, defanged, confidence})
so downstream code can score and correlate. ``extract_indicators`` collapses
those into the legacy flat dict kept in ``articles.indicators_json``.

Precision measures beyond the allowlist:
* domains / URLs are **defang-gated** — a bare mention (nytimes.com) is a
  citation, not an IOC; we only keep it if it was defanged (evil[.]com) or
  sits in an explicit IOC context.
* every IOC carries a confidence (defanged + IOC-context wording raise it).
"""

import logging
import re
import threading
from dataclasses import dataclass

from ..config import INDICATOR_SOCIAL_HANDLES
from ..utils import domain_from_url
from .allowlists import (
    is_benign_domain,
    is_benign_email,
    is_reserved_ip,
    looks_like_version,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Ioc:
    type: str  # ipv4 ipv6 domain url email md5 sha1 sha256 sha512 cve ttp
    value: str  # registry onion bitcoin ethereum ... (twitterHandle ...)
    defanged: bool
    confidence: int  # 0-100


# Wording that signals a value really is an indicator, not a passing mention.
_IOC_CONTEXT = re.compile(
    r"c2|c&c|command.?and.?control|payload|malicious|malware|dropper|beacon|"
    r"exfil|indicator|\bioc\b|hash|sha256|sha1|md5|sample|panel|phish|"
    r"callback|exploit|backdoor|implant|c2 server|drops?\b|staging",
    re.IGNORECASE,
)

# Blob key <- normalized type (legacy flat dict for indicators_json).
_BLOB_KEYS = (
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
# iocsearcher type -> normalized IOC type.
_RENAME = {
    "ip4": "ipv4",
    "ip6": "ipv6",
    "fqdn": "domain",
    "onionAddress": "onion",
}
# Types kept only when the author defanged them. In narrative articles a
# malicious domain/URL is defanged (evil[.]com); a bare mention is a citation.
# Context wording is too easily borrowed from a neighbouring IOC to gate on.
_DEFANG_GATED = {"domain", "url", "onion"}

# Real IOC values are short; anything longer is tracking-param junk or a
# regex over-match. Also keeps values within the unique-index size limit.
_MAX_VALUE_LEN = 1024

_searcher = None
_searcher_lock = threading.Lock()


def _get_searcher():
    global _searcher
    if _searcher is None:
        with _searcher_lock:
            if _searcher is None:
                from iocsearcher.searcher import Searcher

                _searcher = Searcher()
    return _searcher


def _confidence(defanged: bool, has_context: bool, base: int) -> int:
    score = base
    if defanged:
        score += 30
    if has_context:
        score += 15
    return min(score, 100)


def _base_confidence(ntype: str) -> int:
    if ntype in ("cve", "ttp"):
        return 75  # precise, unambiguous formats
    if ntype in _HASH_TYPES:
        return 70
    if ntype in _CRYPTO_TYPES:
        return 70
    if ntype in ("ipv4", "ipv6", "email"):
        return 50
    if ntype == "registry":
        return 55
    return 40  # domains, urls, onion, handles


def extract_iocs(text: str, source_domain: str | None = None) -> list[Ioc]:
    """Extract validated, scored IOCs from article text."""
    if not text:
        return []
    searcher = _get_searcher()
    # search_data applies iocsearcher's validation (TLDs, checksums); keep only
    # raw matches it validated, but use search_raw for offset + defang form.
    validated = {(i.name, i.value) for i in searcher.search_data(text)}

    best: dict[tuple, Ioc] = {}
    for raw_type, value, offset, raw in searcher.search_raw(text):
        if (raw_type, value) not in validated:
            continue
        if len(value) > _MAX_VALUE_LEN:
            continue  # absurdly long value is garbage, not a real IOC

        ntype = _RENAME.get(raw_type, raw_type)
        if ntype in ("ipv4", "ipv6"):
            if is_reserved_ip(value) or looks_like_version(text, value):
                continue
        elif ntype == "email":
            if is_benign_email(value, source_domain):
                continue
        elif ntype == "domain":
            if is_benign_domain(value, source_domain):
                continue
        elif ntype == "url":
            if is_benign_domain(domain_from_url(value), source_domain):
                continue
        elif ntype in _HANDLE_TYPES and not INDICATOR_SOCIAL_HANDLES:
            continue
        elif ntype not in (
            _HASH_TYPES
            | _CRYPTO_TYPES
            | _HANDLE_TYPES
            | {"cve", "ttp", "registry", "onion"}
        ):
            continue  # drop noise types (uuid, phone, iban, ...)

        defanged = raw.lower() != value.lower()
        window = text[max(0, offset - 20) : offset + len(raw) + 20]
        has_context = bool(_IOC_CONTEXT.search(window))

        if ntype in _DEFANG_GATED and not defanged:
            continue  # bare domain/url/onion mention — a citation, not an IOC

        norm_value = value.upper() if ntype in ("cve", "ttp") else value
        ioc = Ioc(
            type=ntype,
            value=norm_value,
            defanged=defanged,
            confidence=_confidence(
                defanged, has_context, _base_confidence(ntype)
            ),
        )
        key = (ntype, norm_value.lower())
        # dedup within an article, keeping the highest-confidence occurrence
        if key not in best or ioc.confidence > best[key].confidence:
            best[key] = ioc
    return list(best.values())


def indicators_to_blob(iocs: list[Ioc]) -> dict:
    """Collapse rich IOC records into the legacy flat dict."""
    blob: dict[str, list] = {key: [] for key in _BLOB_KEYS}
    for ioc in iocs:
        t = ioc.type
        if t == "ipv4" or t == "ipv6":
            blob["ips"].append(ioc.value)
        elif t == "cve":
            blob["cves"].append(ioc.value)
        elif t == "ttp":
            blob["ttps"].append(ioc.value)
        elif t == "email":
            blob["emails"].append(ioc.value)
        elif t == "domain":
            blob["domains"].append(ioc.value)
        elif t == "url":
            blob["urls"].append(ioc.value)
        elif t == "onion":
            blob["onion"].append(ioc.value)
        elif t == "registry":
            blob["registry"].append(ioc.value)
        elif t in _HASH_TYPES:
            blob["hashes"].append(ioc.value)
        elif t in _CRYPTO_TYPES:
            blob["crypto"].append({"kind": t, "value": ioc.value})
        elif t in _HANDLE_TYPES:
            blob["handles"].append({"kind": t, "value": ioc.value})
    for key in (
        "cves",
        "ips",
        "emails",
        "hashes",
        "domains",
        "urls",
        "ttps",
        "registry",
        "onion",
    ):
        blob[key] = sorted(set(blob[key]))
    return blob


def extract_indicators(text: str, source_domain: str | None = None) -> dict:
    """Legacy flat-dict extraction (backward-compatible)."""
    return indicators_to_blob(extract_iocs(text, source_domain))
