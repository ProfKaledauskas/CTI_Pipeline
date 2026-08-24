"""Reddit ingestion via the OAuth API.

Reddit blocks unauthenticated ``.rss`` access, so subreddit listings are
fetched through the OAuth API (app-only ``client_credentials`` grant — no
user login) and rendered into a minimal RSS document the normal feed parser
already understands.

Only *link* posts are surfaced: their external URL becomes the article to
enrich. Self/text posts are skipped — their content lives on Reddit, which
the enrichment fetch can't reach anyway.
"""

import calendar
import logging
import re
import threading
import time
from email.utils import formatdate
from urllib.parse import urlparse
from xml.sax.saxutils import escape

import feedparser
from curl_cffi import requests

from ..config import (
    REDDIT_CLIENT_ID,
    REDDIT_CLIENT_SECRET,
    REDDIT_USER_AGENT,
    REQUEST_TIMEOUT,
)

logger = logging.getLogger(__name__)

TOKEN_URL = "https://www.reddit.com/api/v1/access_token"
API_BASE = "https://oauth.reddit.com"
VALID_SORTS = {"hot", "new", "top", "rising", "controversial", "best"}
POSTS_PER_FETCH = 25


# The external submission URL in a Reddit .atom entry lives in the content
# HTML as the "[link]" anchor; entry.link is only the comment permalink.
_LINK_ANCHOR_RE = re.compile(r'<a href="([^"]+)">\s*\[link\]\s*</a>')
_REDDIT_MEDIA = ("reddit.com", "redd.it")


def _external_submission_url(entry) -> str | None:
    """The off-Reddit article a post links to, or None for self/media posts."""
    if entry.get("content"):
        content = entry["content"][0].get("value", "")
    else:
        content = entry.get("summary", "")
    match = _LINK_ANCHOR_RE.search(content or "")
    if not match:
        return None
    href = match.group(1)
    host = (urlparse(href).hostname or "").lower()
    if not href.startswith("http") or any(m in host for m in _REDDIT_MEDIA):
        return None  # self-post, image, or video — nothing to enrich
    return href


def atom_to_external_rss(raw: bytes) -> bytes:
    """Rewrite a raw Reddit .atom feed into RSS whose item links are the
    external articles each post points to (skipping self/media posts), so the
    enricher fetches the linked research rather than the comment thread."""
    parsed = feedparser.parse(raw)
    sub = (parsed.feed.get("title") or "reddit").strip()
    items = []
    for entry in parsed.entries:
        link = _external_submission_url(entry)
        if not link:
            continue
        title = escape(entry.get("title") or "")
        struct = entry.get("published_parsed") or entry.get("updated_parsed")
        pub = formatdate(
            calendar.timegm(struct) if struct else time.time(), usegmt=True
        )
        guid = escape(entry.get("id") or link)
        items.append(
            "<item>"
            f"<title>{title}</title>"
            f"<link>{escape(link)}</link>"
            f'<guid isPermaLink="false">{guid}</guid>'
            f"<pubDate>{pub}</pubDate>"
            "</item>"
        )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<rss version="2.0"><channel>'
        f"<title>{escape(sub)}</title>"
        "<link>https://www.reddit.com</link>"
        f"{''.join(items)}"
        "</channel></rss>"
    )
    return xml.encode("utf-8")


def fetch_rss_plain(
    url: str,
    user_agent: str = REDDIT_USER_AGENT,
    timeout: int = REQUEST_TIMEOUT,
) -> bytes:
    """Honest, low-frequency fetch of Reddit's public .rss — no browser
    impersonation, truthful User-Agent, the way a plain feed reader (or
    OpenCTI's connector) hits it. Reddit rate-limits this lane (429) rather
    than hard-blocking it the way it blocks browser-impersonating clients
    (403), so keep the poll frequency low. Fallback for when no OAuth app is
    available (Reddit froze self-serve app creation).
    """
    resp = requests.get(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": (
                "application/rss+xml, application/atom+xml, "
                "application/xml;q=0.9, */*;q=0.5"
            ),
        },
        timeout=timeout,
        allow_redirects=True,
    )
    if resp.status_code in (403, 429):
        # Transient IP/rate throttling — skip this cycle, retry next gather.
        logger.warning(
            "Reddit throttled (HTTP %s) — skipping this cycle: %s",
            resp.status_code,
            url,
        )
        return b""
    if resp.status_code != 200:
        raise RuntimeError(f"Reddit RSS HTTP {resp.status_code} for {url}")
    return atom_to_external_rss(resp.content)


def parse_subreddit(url: str) -> tuple[str, str]:
    """('netsec', 'new') from https://www.reddit.com/r/netsec/new/.rss"""
    parts = [p for p in urlparse(url).path.split("/") if p and p != ".rss"]
    sub, sort = "", "new"
    if "r" in parts:
        i = parts.index("r")
        if i + 1 < len(parts):
            sub = parts[i + 1]
        if i + 2 < len(parts) and parts[i + 2] in VALID_SORTS:
            sort = parts[i + 2]
    return sub, sort


def listing_to_rss(sub: str, payload: dict) -> bytes:
    """Render a Reddit listing JSON into minimal RSS 2.0 bytes."""
    items = []
    for child in payload.get("data", {}).get("children", []):
        d = child.get("data", {})
        if d.get("is_self"):
            continue  # text posts live on Reddit; nothing to enrich
        link = d.get("url_overridden_by_dest") or d.get("url") or ""
        if not link.startswith("http"):
            continue
        permalink = "https://www.reddit.com" + d.get("permalink", "")
        title = escape(d.get("title") or "")
        guid = escape(d.get("name") or link)
        pub = formatdate(float(d.get("created_utc", 0)), usegmt=True)
        desc = escape(f"Submitted to r/{sub}: {permalink}")
        items.append(
            "<item>"
            f"<title>{title}</title>"
            f"<link>{escape(link)}</link>"
            f'<guid isPermaLink="false">{guid}</guid>'
            f"<pubDate>{pub}</pubDate>"
            f"<description>{desc}</description>"
            "</item>"
        )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<rss version="2.0"><channel>'
        f"<title>r/{escape(sub)}</title>"
        f"<link>https://www.reddit.com/r/{escape(sub)}</link>"
        f"<description>Reddit r/{escape(sub)} link posts</description>"
        f"{''.join(items)}"
        "</channel></rss>"
    )
    return xml.encode("utf-8")


class RedditClient:
    """App-only Reddit OAuth client with a cached, auto-refreshing token."""

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        user_agent: str,
        timeout: int = REQUEST_TIMEOUT,
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.user_agent = user_agent
        self.timeout = timeout
        self._session = requests.Session()
        self._token: str | None = None
        self._token_expiry = 0.0
        self._lock = threading.Lock()

    def _ensure_token(self) -> str:
        with self._lock:
            if self._token and time.time() < self._token_expiry - 60:
                return self._token
            resp = self._session.post(
                TOKEN_URL,
                auth=(self.client_id, self.client_secret),
                data={"grant_type": "client_credentials"},
                headers={"User-Agent": self.user_agent},
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Reddit OAuth token request failed: HTTP "
                    f"{resp.status_code}"
                )
            payload = resp.json()
            self._token = payload["access_token"]
            self._token_expiry = time.time() + payload.get("expires_in", 3600)
            logger.info("Reddit OAuth token acquired")
            return self._token

    def get_feed_bytes(self, url: str) -> bytes:
        sub, sort = parse_subreddit(url)
        if not sub:
            raise RuntimeError(f"Could not parse a subreddit from {url}")
        token = self._ensure_token()
        resp = self._session.get(
            f"{API_BASE}/r/{sub}/{sort}",
            params={"limit": POSTS_PER_FETCH, "raw_json": 1},
            headers={
                "Authorization": f"Bearer {token}",
                "User-Agent": self.user_agent,
            },
            timeout=self.timeout,
        )
        if resp.status_code != 200:
            raise RuntimeError(
                f"Reddit API HTTP {resp.status_code} for r/{sub}/{sort}"
            )
        return listing_to_rss(sub, resp.json())


_client: RedditClient | None = None
_client_ready = False
_client_lock = threading.Lock()


def get_reddit_client() -> RedditClient | None:
    """Return a shared RedditClient, or None if credentials aren't set."""
    global _client, _client_ready
    with _client_lock:
        if not _client_ready:
            _client_ready = True
            if REDDIT_CLIENT_ID and REDDIT_CLIENT_SECRET:
                _client = RedditClient(
                    REDDIT_CLIENT_ID,
                    REDDIT_CLIENT_SECRET,
                    REDDIT_USER_AGENT,
                )
                logger.info("Reddit OAuth client configured")
            else:
                logger.info(
                    "Reddit OAuth not configured "
                    "(INTEL_REDDIT_CLIENT_ID/SECRET unset)"
                )
        return _client
