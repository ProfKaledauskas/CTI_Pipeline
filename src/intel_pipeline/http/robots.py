import logging
from urllib.parse import urlparse

import protego

logger = logging.getLogger(__name__)

_EMPTY = protego.Protego.parse("")


def _domain(url: str) -> str:
    return urlparse(url).netloc.lower().removeprefix("www.")


def _base_url(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


class RobotsCache:
    """Fetches and caches robots.txt per domain for the lifetime of a pipeline run."""

    def __init__(self, http_client) -> None:
        self._http_client = http_client
        self._cache: dict[str, protego.Protego] = {}

    def _fetch(self, domain: str, base_url: str) -> protego.Protego:
        robots_url = f"{base_url}/robots.txt"
        try:
            text = self._http_client.get_text(robots_url)
            return protego.Protego.parse(text)
        except Exception as exc:
            logger.debug("Could not fetch robots.txt for %s: %s", domain, exc)
            return _EMPTY

    def _get(self, domain: str, base_url: str) -> protego.Protego:
        if domain not in self._cache:
            self._cache[domain] = self._fetch(domain, base_url)
        return self._cache[domain]

    def is_allowed(self, url: str) -> bool:
        domain = _domain(url)
        base_url = _base_url(url)
        robots = self._get(domain, base_url)
        return robots.can_fetch(url, "*")
