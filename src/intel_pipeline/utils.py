import hashlib
import json
import logging
from .rate_limit import DomainRateLimiter
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from curl_cffi import requests

TRACKING_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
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


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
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


class HttpClient:
    def __init__(
        self,
        timeout: int,
        impersonate: str,
        min_seconds_between_requests_per_domain: float = 0.0,
    ) -> None:
        self.timeout = timeout
        self.impersonate = impersonate
        self.session = requests.Session()
        self.rate_limiter = DomainRateLimiter(
            min_seconds_between_requests_per_domain
        )

    def _get(self, url: str):
        self.rate_limiter.wait(url)

        response = self.session.get(
            url,
            timeout=self.timeout,
            impersonate=self.impersonate,
            allow_redirects=True,
        )
        
        if response.status_code >= 400:
            raise RuntimeError(f"HTTP {response.status_code} for {url}")

        return response
        
        
    def get_bytes(self, url: str) -> bytes:
        return self._get(url).content

    def get_text(self, url: str) -> str:
        return self._get(url).text