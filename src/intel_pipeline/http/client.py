import logging
import threading
import time

from curl_cffi import requests

from .rate_limit import DomainRateLimiter

logger = logging.getLogger(__name__)

PERMANENT_ERRORS = {401, 403, 404, 410}
TRANSIENT_ERRORS = {429, 500, 502, 503, 504}


class HttpError(RuntimeError):
    """A final (non-retryable, or retry-exhausted) HTTP error response.

    Carries the numeric ``status`` so callers can decide whether the
    failure is worth escalating to the browser fallback (e.g. 403/429).
    """

    def __init__(self, status: int, url: str) -> None:
        super().__init__(f"HTTP {status} for {url}")
        self.status = status
        self.url = url


class NetworkError(RuntimeError):
    """A transport-level failure with no HTTP response (DNS, TLS, connection
    reset, timeout). ``curl_code`` is the libcurl error number when known, so
    callers can escalate the browser-recoverable ones (TLS/connection) while
    leaving the hopeless ones (DNS) to fail.
    """

    def __init__(
        self, url: str, curl_code: int | None = None, original=None
    ) -> None:
        super().__init__(f"Network error for {url}: {original}")
        self.url = url
        self.curl_code = curl_code
        self.original = original


class HttpClient:
    """Thread-safe HTTP client. Each thread gets its own curl Session."""

    def __init__(
        self,
        timeout: int,
        impersonate: str,
        rate_limiter: DomainRateLimiter | None = None,
    ) -> None:
        self.timeout = timeout
        self.impersonate = impersonate
        self._local = threading.local()
        self.rate_limiter = rate_limiter or DomainRateLimiter(0.0)

    @property
    def session(self) -> requests.Session:
        if not hasattr(self._local, "session"):
            self._local.session = requests.Session()
        return self._local.session

    def _get(self, url: str):
        max_attempts = 3
        base_delay = 1.0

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
                    delay = base_delay * (2**attempt)
                    logger.warning(
                        "Network error on attempt %s/%s for %s: %s"
                        " — retrying in %.1fs",
                        attempt + 1,
                        max_attempts,
                        url,
                        exc,
                        delay,
                    )
                    time.sleep(delay)
                    continue
                raise NetworkError(
                    url, curl_code=getattr(exc, "code", None), original=exc
                ) from exc

            status = response.status_code

            if status < 400:
                return response

            if status in PERMANENT_ERRORS:
                raise HttpError(status, url)

            if status in TRANSIENT_ERRORS:
                if attempt < max_attempts - 1:
                    retry_after = response.headers.get("Retry-After")
                    delay = (
                        float(retry_after)
                        if retry_after and retry_after.isdigit()
                        else base_delay * (2**attempt)
                    )
                    logger.warning(
                        "HTTP %s on attempt %s/%s for %s — retrying in %.1fs",
                        status,
                        attempt + 1,
                        max_attempts,
                        url,
                        delay,
                    )
                    time.sleep(delay)
                    continue
                raise HttpError(status, url)

            raise HttpError(status, url)

        raise RuntimeError(f"All {max_attempts} attempts failed for {url}")

    def get_bytes(self, url: str) -> bytes:
        return self._get(url).content

    def get_text(self, url: str) -> str:
        return self._get(url).text
