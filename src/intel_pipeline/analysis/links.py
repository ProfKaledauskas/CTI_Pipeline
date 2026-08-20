import re
from urllib.parse import urljoin, urlparse

import trafilatura
from lxml import etree

# Domains that are noise: social, CDN, analytics, auth, legal boilerplate
_BLOCKED_DOMAINS = {
    # Social
    "twitter.com",
    "x.com",
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "youtube.com",
    "youtu.be",
    "tiktok.com",
    "pinterest.com",
    "reddit.com",
    "t.me",
    "telegram.me",
    "whatsapp.com",
    "discord.com",
    "discord.gg",
    "snapchat.com",
    "tumblr.com",
    # Search / Google
    "google.com",
    "google.co.uk",
    "googleapis.com",
    "googletagmanager.com",
    "googleadservices.com",
    "googlesyndication.com",
    "bing.com",
    "yahoo.com",
    "duckduckgo.com",
    # CDN / tech infra
    "cloudflare.com",
    "fastly.com",
    "akamai.com",
    "amazonaws.com",
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    "cloudfront.net",
    "azureedge.net",
    # Analytics / tracking
    "doubleclick.net",
    "adnxs.com",
    "scorecardresearch.com",
    "quantserve.com",
    "parsely.com",
    "segment.com",
    "hotjar.com",
    "newrelic.com",
    "datadog.com",
    "sentry.io",
    # Link shorteners (opaque)
    "bit.ly",
    "tinyurl.com",
    "ow.ly",
    "buff.ly",
    "rebrand.ly",
    "short.io",
    "t.co",
    # App stores / software dist
    "play.google.com",
    "apps.apple.com",
    "github.com",
    "gitlab.com",
    "pypi.org",
    "npmjs.com",
    "hub.docker.com",
    # Legal / generic
    "creativecommons.org",
    "opensource.org",
    # Email / auth
    "accounts.google.com",
    "login.microsoftonline.com",
    "auth0.com",
    "okta.com",
    # Wikipedia / reference (generic, low signal)
    "wikipedia.org",
    "wikimedia.org",
    # WordPress theme / plugin CDNs (appear in page boilerplate, not content)
    "bavotasan.com",
    "wpengine.com",
    "themes.com",
    "wp.com",
    "wordpress.com",
    "wordpress.org",
    "gravatar.com",
    "akismet.com",
    # Cookie / privacy compliance registries (GDPR boilerplate)
    "cookiedatabase.org",
    "cookiebot.com",
    "cookiepro.com",
    "onetrust.com",
    "trustarc.com",
    "iubenda.com",
    # Generic news aggregators that add no source signal
    "feedly.com",
    "flipboard.com",
    "pocket.com",
    "instapaper.com",
    # Archive / cache proxies
    "web.archive.org",
    "archive.org",
    "archive.ph",
    "archive.is",
    "webcache.googleusercontent.com",
    # Generic paywalled or subscription walls
    "medium.com",
    "substack.com",
}

# Path segments that indicate non-article pages
_BLOCKED_PATH_FRAGMENTS = {
    "/tag/",
    "/tags/",
    "/category/",
    "/categories/",
    "/author/",
    "/authors/",
    "/page/",
    "/search",
    "/feed",
    "/feeds/",
    "/rss",
    "/atom",
    "/login",
    "/signup",
    "/register",
    "/subscribe",
    "/advertise",
    "/about",
    "/contact",
    "/privacy",
    "/terms",
    "/sitemap",
    "/wp-content/",
    "/wp-json/",
    "javascript:",
    "mailto:",
    "tel:",
}

# File extensions that are not articles
_BLOCKED_EXTENSIONS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".exe",
    ".dmg",
    ".apk",
    ".mp4",
    ".mp3",
    ".avi",
    ".mov",
    ".css",
    ".js",
    ".woff",
    ".woff2",
    ".xml",
    ".json",
    ".rss",
    ".atom",
}

_MIN_ANCHOR_LEN = 3  # ignore empty/icon anchors
_MIN_ANCHOR_WORDS = (
    2  # require at least 2 words — filters "More →", "Click here", etc.
)
_MAX_LINKS_PER_ARTICLE = 30

# Anchor phrases that are pure navigation / boilerplate regardless of length
_BLOCKED_ANCHOR_PHRASES = {
    "read more",
    "more →",
    "more",
    "click here",
    "here",
    "learn more",
    "source",
    "link",
    "visit",
    "view",
    "see more",
    "full article",
    "original article",
    "continue reading",
    "read the full",
    "full story",
    "read article",
    "via",
    "via:",
    "original",
    "permalink",
    "read more about these purposes",
    "manage consent",
    "cookie settings",
    "privacy policy",
    "terms of service",
    "terms of use",
    "cookie policy",
    "subscribe",
    "newsletter",
    "sign up",
    "log in",
    "login",
    "back to top",
    "share",
    "tweet",
    "follow us",
}


def _domain(url: str) -> str:
    return urlparse(url).netloc.lower().removeprefix("www.")


def _is_noise(href: str, anchor: str) -> bool:
    parsed = urlparse(href)

    if parsed.scheme not in ("http", "https"):
        return True

    domain = parsed.netloc.lower().removeprefix("www.")
    if not domain:
        return True

    if domain in _BLOCKED_DOMAINS:
        return True

    # Any subdomain of a blocked domain
    if any(domain.endswith(f".{bd}") for bd in _BLOCKED_DOMAINS):
        return True

    path = parsed.path.lower()
    ext = path.rsplit(".", 1)[-1] if "." in path.split("/")[-1] else ""
    if f".{ext}" in _BLOCKED_EXTENSIONS:
        return True

    if any(frag in path for frag in _BLOCKED_PATH_FRAGMENTS):
        return True

    # Anchor text too short to be meaningful
    anchor_stripped = anchor.strip()
    if len(anchor_stripped) < _MIN_ANCHOR_LEN:
        return True

    # Require at least 2 words — blocks "More →", "Source", "Here", etc.
    if len(anchor_stripped.split()) < _MIN_ANCHOR_WORDS:
        return True

    # Blocked boilerplate anchor phrases (case-insensitive exact match)
    anchor_lower = anchor_stripped.lower()
    # Strip trailing arrows/punctuation for matching
    anchor_norm = anchor_lower.rstrip(" →>·—-").strip()
    if (
        anchor_norm in _BLOCKED_ANCHOR_PHRASES
        or anchor_lower in _BLOCKED_ANCHOR_PHRASES
    ):
        return True

    return False


def _extract_xml(html: str, article_url: str, **kwargs) -> str | None:
    return trafilatura.extract(
        html,
        url=article_url,
        include_links=True,
        include_comments=False,
        include_images=False,
        output_format="xml",
        **kwargs,
    )


def _iter_article_links(html: str, article_url: str):
    xml_str = (
        _extract_xml(html, article_url, favor_precision=True)
        or _extract_xml(html, article_url)
        or _extract_xml(html, article_url, favor_recall=True)
    )
    if not xml_str:
        return

    try:
        root = etree.fromstring(xml_str.encode("utf-8", errors="replace"))
    except Exception:
        return

    # trafilatura XML: links are <ref target="URL">anchor text</ref>
    for el in root.iter("ref"):
        href = (el.get("target") or "").strip()
        if not href:
            continue
        anchor = "".join(el.itertext()).strip()
        anchor = re.sub(r"\s+", " ", anchor)[:200]
        yield href, anchor


def extract_outbound_links(html: str, article_url: str) -> list[dict]:
    if not html:
        return []

    source_domain = _domain(article_url)
    seen_urls: set[str] = set()
    results: list[dict] = []

    for href, anchor in _iter_article_links(html, article_url):
        try:
            href = urljoin(article_url, href)
        except Exception:
            continue

        parsed = urlparse(href)
        href = parsed._replace(fragment="").geturl()

        if _is_noise(href, anchor):
            continue

        domain = _domain(href)
        if domain == source_domain:
            continue

        if href in seen_urls:
            continue

        seen_urls.add(href)
        domain_count = sum(1 for r in results if r["domain"] == domain)
        if domain_count >= 3:
            continue

        results.append({"url": href, "anchor": anchor, "domain": domain})

        if len(results) >= _MAX_LINKS_PER_ARTICLE:
            break

    return results
