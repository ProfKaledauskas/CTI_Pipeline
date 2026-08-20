import hashlib
import json
import logging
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
    "sha256_text",
    "json_dump",
    "json_load_list",
]
