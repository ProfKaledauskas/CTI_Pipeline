import hashlib
import json
import logging
import re
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .http import HttpClient

TRACKING_PARAMS = {
    # UTM (Google Analytics campaigns)
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_source_platform",
    # Google
    "gclid",
    "gclsrc",
    "gad_source",
    # Facebook / Meta
    "fbclid",
    "_fbp",
    "_fbc",
    # Microsoft / Bing
    "msclkid",
    # Mailchimp
    "mc_cid",
    "mc_eid",
    # HubSpot
    "_hsenc",
    "_hsmi",
    "hsa_acc",
    "hsa_cam",
    "hsa_grp",
    "hsa_ad",
    "hsa_src",
    "hsa_tgt",
    "hsa_kw",
    "hsa_mt",
    "hsa_net",
    "hsa_ver",
    # Marketo
    "mkt_tok",
    # Vero
    "vgo_ee",
    # AMP
    "amp_js_v",
    "amp_gsa",
    "amp_r",
    # Generic click/session trackers
    "ref",
    "referrer",
    "source",
    "trk",
    "trkCampaign",
    "sc_campaign",
    "sc_channel",
    "sc_content",
    "sc_medium",
    "sc_outcome",
    "cid",
    "icid",
}

BLOCKED_EXTENSIONS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".svg",
    ".pdf",
    ".zip",
    ".gz",
    ".xml",
    ".rss",
    ".atom",
    ".json",
    ".txt",
}

BLOCKED_PATH_MARKERS = {
    "/tag/",
    "/tags/",
    "/category/",
    "/categories/",
    "/author/",
    "/authors/",
    "/search",
    "/feed",
    "/feeds/",
    "/forums/",
    "/glossary/",
}


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        for key, val in record.__dict__.items():
            if key not in {
                "name",
                "msg",
                "args",
                "levelname",
                "levelno",
                "pathname",
                "filename",
                "module",
                "exc_info",
                "exc_text",
                "stack_info",
                "lineno",
                "funcName",
                "created",
                "msecs",
                "relativeCreated",
                "thread",
                "threadName",
                "processName",
                "process",
                "message",
                "taskName",
            }:
                entry[key] = val
        return json.dumps(entry, ensure_ascii=False, default=str)


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(_JsonFormatter())
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        handlers=[handler],
    )


def load_nonempty_lines(file_path: Path) -> list[str]:
    lines: list[str] = []
    with open(file_path, "r", encoding="utf-8") as handle:
        for line in handle:
            value = line.strip()
            if value and not value.startswith("#"):
                lines.append(value)
    return lines


def normalize_url(url: str) -> str:
    if not url:
        return ""

    parsed = urlparse(url.strip())
    path = parsed.path.rstrip("/") or "/"

    clean_query = [
        (key, value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if key.lower() not in TRACKING_PARAMS
    ]

    normalized = parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
        path=path,
        query=urlencode(clean_query),
        fragment="",
    )

    return urlunparse(normalized)


def domain_from_url(url: str) -> str:
    return urlparse(url).netloc.lower().removeprefix("www.")


def base_url_from_url(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def is_probably_content_url(url: str) -> bool:
    parsed = urlparse(url)
    path_lower = parsed.path.lower()

    if parsed.scheme not in {"http", "https"}:
        return False

    suffix = PurePosixPath(path_lower).suffix
    if suffix in BLOCKED_EXTENSIONS:
        return False

    for marker in BLOCKED_PATH_MARKERS:
        if marker in path_lower:
            return False

    return True


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


_WORD_RE = re.compile(r"\w+")


def simhash(text: str, ngram: int = 3) -> int:
    """64-bit SimHash of the text's word-shingles. Near-duplicate texts have
    fingerprints a few bits apart (small Hamming distance)."""
    tokens = _WORD_RE.findall(text.lower())
    if len(tokens) >= ngram:
        shingles = [
            " ".join(tokens[i : i + ngram])
            for i in range(len(tokens) - ngram + 1)
        ]
    else:
        shingles = tokens
    if not shingles:
        return 0
    bits = [0] * 64
    for shingle in shingles:
        digest = hashlib.blake2b(
            shingle.encode("utf-8"), digest_size=8
        ).digest()
        h = int.from_bytes(digest, "big")
        for i in range(64):
            bits[i] += 1 if (h >> i) & 1 else -1
    fingerprint = 0
    for i in range(64):
        if bits[i] > 0:
            fingerprint |= 1 << i
    return fingerprint


def simhash_bands(fingerprint: int) -> tuple[int, int, int, int]:
    """Split a 64-bit SimHash into four 16-bit bands. For a Hamming distance
    <= 3, near-duplicates share at least one band (pigeonhole), so band
    equality is a cheap indexed candidate filter."""
    return (
        fingerprint & 0xFFFF,
        (fingerprint >> 16) & 0xFFFF,
        (fingerprint >> 32) & 0xFFFF,
        (fingerprint >> 48) & 0xFFFF,
    )


def bands_to_simhash(b0: int, b1: int, b2: int, b3: int) -> int:
    return b0 | (b1 << 16) | (b2 << 32) | (b3 << 48)


def hamming_distance(a: int, b: int) -> int:
    return (a ^ b).bit_count()


# Periodic digests (weekly newsletters, roundups, Patch Tuesday round-ups) list
# IOCs and CVEs from many unrelated stories. Their boilerplate fools SimHash,
# and their aggregated indicators hub unrelated incidents together, so they are
# excluded from both fuzzy near-dup dedup and incident clustering.
_DIGEST_RE = re.compile(
    r"newsletter|round\s*\d+|round[\s-]?up|week in review|patch tuesday"
    r"|weekly\s+(?:recap|roundup|round[\s-]?up|digest|briefing|newsletter"
    r"|bulletin|update)|security bulletin|intelligence insights"
    r"|threat (?:roundup|digest)|month in review",
    re.IGNORECASE,
)


def is_periodic_digest(title: str | None) -> bool:
    """True if a title looks like a periodic digest / roundup / recap."""
    return bool(title and _DIGEST_RE.search(title))


def json_dump(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)


def json_load_list(value: str | None) -> list[str]:
    if not value:
        return []
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return []
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    return []


__all__ = [
    "HttpClient",
    "configure_logging",
    "load_nonempty_lines",
    "normalize_url",
    "domain_from_url",
    "base_url_from_url",
    "is_probably_content_url",
    "is_periodic_digest",
    "sha256_text",
    "json_dump",
    "json_load_list",
]
