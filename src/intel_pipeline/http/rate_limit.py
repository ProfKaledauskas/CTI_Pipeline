import logging
import threading
import time
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def _hostname_from_url(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


class DomainRateLimiter:
    """Enforce a minimum interval between requests to the same host.

    ``overrides`` maps hostnames to a custom interval for domains that
    need more spacing than the default (e.g. aggressive 429 responders).
    A bare domain override also matches its "www." variant.
    """

    def __init__(
        self,
        min_interval_seconds: float,
        overrides: dict[str, float] | None = None,
    ) -> None:
        self.min_interval_seconds = max(0.0, float(min_interval_seconds))
        self.overrides = {
            domain.lower(): max(0.0, float(seconds))
            for domain, seconds in (overrides or {}).items()
        }
        self._last_request_started_at: dict[str, float] = {}
        self._lock = threading.Lock()

    def _interval_for(self, domain: str) -> float:
        override = self.overrides.get(domain)
        if override is None and domain.startswith("www."):
            override = self.overrides.get(domain[4:])
        if override is None:
            return self.min_interval_seconds
        return override

    def wait(self, url: str) -> None:
        domain = _hostname_from_url(url)
        if not domain:
            return

        interval = self._interval_for(domain)
        if interval <= 0:
            return

        while True:
            with self._lock:
                now = time.monotonic()
                last_started_at = self._last_request_started_at.get(domain)

                if last_started_at is None:
                    self._last_request_started_at[domain] = now
                    return

                elapsed = now - last_started_at
                remaining = interval - elapsed

                if remaining <= 0:
                    self._last_request_started_at[domain] = now
                    return
                # Release lock before sleeping so other domains aren't blocked
                sleep_for = remaining

            logger.debug(
                "Rate limiting domain %s; sleeping %.2fs", domain, sleep_for
            )
            time.sleep(sleep_for)
