import logging
import threading
import time

from curl_cffi import requests

from .rate_limit import DomainRateLimiter

logger = logging.getLogger(__name__)


class HttpClient:
    """Thread-safe HTTP client. Each thread gets its own curl Session.

    Sessions persist cookies across requests to the same domain, which helps
    with sites that set consent or bot-detection cookies on the first visit.
    """

    def __init__(
        self,
        timeout: int,
        impersonate: str,
        min_seconds_between_requests_per_domain: float = 0.0,
    ) -> None:
        self.timeout = timeout
        self.impersonate = impersonate
        self._local = threading.local()
        self.rate_limiter = DomainRateLimiter(
            min_seconds_between_requests_per_domain
        )

    @property
    def session(self) -> requests.Session:
        if not hasattr(self._local, "session"):
            sess = requests.Session()
            # Persist cookies across requests so consent/tracking cookies set
            # on the homepage carry over to article fetches on the same domain.
            sess.cookies.update({})
            self._local.session = sess
        return self._local.session

    def _warm_domain(self, url: str) -> None:
        """GET the site root to collect any initial cookies before the real request."""
        from ..utils import base_url_from_url
        base = base_url_from_url(url)
        try:
            self.rate_limiter.wait(base)
            self.session.get(
                base,
                timeout=self.timeout,
                impersonate=self.impersonate,
                allow_redirects=True,
            )
            logger.debug("Cookie warm-up done for %s", base)
        except Exception as exc:
            logger.debug("Cookie warm-up failed for %s: %s", base, exc)

    def _get(self, url: str):
        PERMANENT_ERRORS = {404, 410}
        TRANSIENT_ERRORS = {429, 500, 502, 503, 504}
        # On 401/403 we retry once after warming cookies from the domain root.
        AUTH_ERRORS = {401, 403}

        max_attempts = 3
        base_delay = 1.0
        _warmed: set[str] = set()

        for attempt in range(max_attempts):
            self.rate_limiter.wait(url)

            try:
                response = self.session.get(
                    url,
                    timeout=self.timeout,
                    impersonate=self.impersonate,
                    allow_redirects=True,
                )
            except Exception as exc:
                if attempt < max_attempts - 1:
                    delay = base_delay * (2 ** attempt)
                    logger.warning(
                        "Network error on attempt %s/%s for %s: %s — retrying in %.1fs",
                        attempt + 1, max_attempts, url, exc, delay,
                    )
                    time.sleep(delay)
                    continue
                raise

            status = response.status_code

            if status < 400:
                return response

            if status in PERMANENT_ERRORS:
                raise RuntimeError(f"HTTP {status} for {url}")

            if status in AUTH_ERRORS:
                from ..utils import domain_from_url
                domain = domain_from_url(url)
                if domain not in _warmed and attempt < max_attempts - 1:
                    _warmed.add(domain)
                    logger.info(
                        "HTTP %s for %s — warming cookies from domain root and retrying",
                        status, url,
                    )
                    self._warm_domain(url)
                    continue
                raise RuntimeError(f"HTTP {status} for {url}")

            if status in TRANSIENT_ERRORS:
                if attempt < max_attempts - 1:
                    retry_after = response.headers.get("Retry-After")
                    delay = float(retry_after) if retry_after and retry_after.isdigit() else base_delay * (2 ** attempt)
                    logger.warning(
                        "HTTP %s on attempt %s/%s for %s — retrying in %.1fs",
                        status, attempt + 1, max_attempts, url, delay,
                    )
                    time.sleep(delay)
                    continue
                raise RuntimeError(f"HTTP {status} for {url}")

            raise RuntimeError(f"HTTP {status} for {url}")

        raise RuntimeError(f"All {max_attempts} attempts failed for {url}")

    def get_bytes(self, url: str) -> bytes:
        return self._get(url).content

    def get_text(self, url: str) -> str:
        return self._get(url).text
