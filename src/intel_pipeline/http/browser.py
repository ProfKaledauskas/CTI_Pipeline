"""Headless-browser fallback fetcher (Patchright).

Standby for requests that defeat the plain HTTP client:

* Article pages — WAF 403s, anti-bot challenge pages served with HTTP 200,
  and client-side-rendered pages that extract to (near-)empty text.
  Fetched with ``get_text`` (fully rendered DOM).
* Feed endpoints — 403/429 bot-walls, challenge pages, and recoverable
  TLS/connection failures on RSS/Atom URLs. Fetched with ``get_bytes``
  (raw response body, so feedparser sees real XML, not the browser's
  XML-viewer wrapper).
"""

import logging
import threading
from concurrent.futures import ThreadPoolExecutor

from ..config import (
    BROWSER_CHALLENGE_RETRIES,
    BROWSER_CHALLENGE_WAIT_SECONDS,
    BROWSER_ENGINE,
    BROWSER_FALLBACK_ENABLED,
    BROWSER_TIMEOUT,
)
from .rate_limit import DomainRateLimiter

logger = logging.getLogger(__name__)

# Markers of anti-bot interstitials that arrive with HTTP 200.
CHALLENGE_MARKERS = (
    "just a moment",
    "checking your browser",
    "verify you are human",
    "challenge-container",
    "cf-chl",
    "awswaf",
    "_incapsula_",
    "perimeterx",
)

# Interstitials are small pages; anything bigger is almost certainly a
# real article (which might legitimately quote a marker phrase).
_CHALLENGE_MAX_HTML_BYTES = 100_000


def looks_like_challenge(html: str | None) -> bool:
    """True when the HTML looks like an anti-bot interstitial page."""
    if not html or len(html) > _CHALLENGE_MAX_HTML_BYTES:
        return False
    sample = html.lower()
    return any(marker in sample for marker in CHALLENGE_MARKERS)


class BrowserFetcher:
    """Thread-safe, lazily started headless-browser fetcher.

    All browser work runs on one dedicated executor thread because the
    sync Playwright API is bound to the thread that created it.
    Fallback traffic is a trickle, so serializing fetches is fine.

    Also tracks domains that needed the browser so future fetches for
    them can skip the doomed plain-HTTP attempt (see prefers_browser).
    """

    def __init__(
        self,
        timeout: int = BROWSER_TIMEOUT,
        rate_limiter: DomainRateLimiter | None = None,
    ) -> None:
        self._timeout_ms = timeout * 1000
        self._rate_limiter = rate_limiter
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="browser"
        )
        self._pw = None
        self._browser = None
        self._camoufox = None
        self._browser_first: set[str] = set()
        self._lock = threading.Lock()
        self.enabled = BROWSER_FALLBACK_ENABLED and self._importable()

    @staticmethod
    def _importable() -> bool:
        module = "camoufox" if BROWSER_ENGINE == "camoufox" else "patchright"
        try:
            __import__(module)
        except ImportError:
            logger.warning(
                "%s is not installed — browser fallback disabled", module
            )
            return False
        return True

    # -- sticky per-domain routing --------------------------------------

    def prefers_browser(self, domain: str) -> bool:
        """True when this domain is known to need the browser."""
        with self._lock:
            return domain in self._browser_first

    def remember_domain(self, domain: str) -> None:
        """Route future fetches for this domain straight to the browser."""
        if not domain:
            return
        with self._lock:
            if domain not in self._browser_first:
                logger.info("Domain now browser-first: %s", domain)
                self._browser_first.add(domain)

    # -- fetching -------------------------------------------------------

    def get_text(self, url: str) -> str:
        """Return fully rendered page HTML for url (for article pages)."""
        if not self.enabled:
            raise RuntimeError("Browser fallback is disabled")
        if self._rate_limiter is not None:
            self._rate_limiter.wait(url)
        return self._executor.submit(self._fetch, url).result()

    def get_bytes(self, url: str) -> bytes:
        """Return the raw response bytes for url (for RSS/Atom feeds)."""
        if not self.enabled:
            raise RuntimeError("Browser fallback is disabled")
        if self._rate_limiter is not None:
            self._rate_limiter.wait(url)
        return self._executor.submit(self._fetch_bytes, url).result()

    def close(self) -> None:
        if self._browser is not None or self._pw is not None:
            try:
                self._executor.submit(self._shutdown).result(timeout=15)
            except Exception:
                logger.warning("Browser shutdown did not finish cleanly")
        self._executor.shutdown(wait=False)

    # -- browser-thread internals ---------------------------------------

    def _ensure_browser(self):
        if self._browser is not None:
            return self._browser

        if BROWSER_ENGINE == "camoufox":
            from camoufox.sync_api import Camoufox

            self._camoufox = Camoufox(headless=True)
            self._browser = self._camoufox.__enter__()
            logger.info("Camoufox browser started")
            return self._browser

        from patchright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        # Real Chrome first (best fingerprint), bundled Chromium next,
        # then --no-sandbox for locked-down container environments.
        attempts = (
            {"channel": "chrome", "headless": True},
            {"headless": True},
            {"headless": True, "args": ["--no-sandbox"]},
        )
        last_exc: Exception | None = None
        for kwargs in attempts:
            try:
                self._browser = self._pw.chromium.launch(**kwargs)
                logger.info("Chromium launched (%s)", kwargs)
                return self._browser
            except Exception as exc:
                last_exc = exc
        # Every launch failed (e.g. no browser installed — run
        # "patchright install chromium"). Stop the Playwright loop we just
        # started; otherwise it stays running on this thread and the next
        # attempt misreports it as "Sync API inside the asyncio loop".
        try:
            self._pw.stop()
        except Exception:
            pass
        self._pw = None
        raise RuntimeError(
            f"Could not launch browser (is it installed? "
            f"'patchright install chromium'): {last_exc}"
        )

    def _fetch(self, url: str) -> str:
        # NOTE: no request interception (resource blocking) on purpose —
        # routing measurably raises bot-detection risk. Revisit when
        # proxy bandwidth becomes a cost factor.
        context = self._ensure_browser().new_context()
        try:
            page = context.new_page()
            page.goto(
                url, timeout=self._timeout_ms, wait_until="domcontentloaded"
            )
            try:
                page.wait_for_load_state("networkidle", timeout=10_000)
            except Exception:
                pass  # some pages never go idle; content is often fine
            html = page.content()
            for _ in range(BROWSER_CHALLENGE_RETRIES):
                if not looks_like_challenge(html):
                    break
                page.wait_for_timeout(BROWSER_CHALLENGE_WAIT_SECONDS * 1000)
                html = page.content()
            if looks_like_challenge(html):
                raise RuntimeError(f"Challenge page not cleared for {url}")
            return html
        finally:
            context.close()

    def _fetch_bytes(self, url: str) -> bytes:
        # Feeds want the raw XML bytes, not a rendered DOM. We open a real
        # page first so any JS/WAF challenge gets solved and its clearance
        # cookie lands in the context, then fetch the feed itself with an
        # XML-preferring Accept header (a browser's default text/html Accept
        # makes content-negotiating servers return HTML instead of the feed).
        # ignore_https_errors: this path is the fallback for feeds that
        # already failed strict TLS (e.g. a server with a broken cert chain),
        # so tolerating cert errors here is the point, not a regression.
        context = self._ensure_browser().new_context(ignore_https_errors=True)
        try:
            page = context.new_page()
            try:
                page.goto(
                    url,
                    timeout=self._timeout_ms,
                    wait_until="domcontentloaded",
                )
            except Exception:
                pass  # download/nav error — cookies may still be set

            try:
                landing = page.content()
            except Exception:
                landing = ""

            if looks_like_challenge(landing):
                for _ in range(BROWSER_CHALLENGE_RETRIES):
                    page.wait_for_timeout(
                        BROWSER_CHALLENGE_WAIT_SECONDS * 1000
                    )
                    landing = page.content()
                    if not looks_like_challenge(landing):
                        break
                if looks_like_challenge(landing):
                    raise RuntimeError(f"Challenge page not cleared for {url}")

            # Raw request inside the browser context: reuses the clearance
            # cookies and browser fingerprint, returns the unrendered body.
            api = context.request.get(
                url,
                headers={
                    "Accept": (
                        "application/rss+xml, application/atom+xml, "
                        "application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5"
                    )
                },
                timeout=self._timeout_ms,
            )
            return api.body()
        finally:
            context.close()

    def _shutdown(self) -> None:
        if self._camoufox is not None:
            self._camoufox.__exit__(None, None, None)
            self._camoufox = None
            self._browser = None
            return
        if self._browser is not None:
            self._browser.close()
            self._browser = None
        if self._pw is not None:
            self._pw.stop()
            self._pw = None
