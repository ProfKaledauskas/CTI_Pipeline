from dataclasses import dataclass
from urllib.parse import urlparse


GLOBAL_BLOCKED_PATHS: frozenset[str] = frozenset({
    "/",
    "/about",
    "/about/",
    "/contact",
    "/contact/",
    "/contacts",
    "/contacts/",
    "/pricing",
    "/pricing/",
    "/careers",
    "/careers/",
    "/jobs",
    "/jobs/",
    "/privacy",
    "/privacy/",
    "/terms",
    "/terms/",
    "/terms-of-use",
    "/terms-of-use/",
    "/terms-of-service",
    "/terms-of-service/",
    "/advertise",
    "/advertise/",
    "/login",
    "/login/",
    "/signup",
    "/signup/",
    "/register",
    "/register/",
    "/newsletter",
    "/newsletter/",
    "/partners",
    "/partners/",
    "/legal",
    "/legal/",
    "/cookie-policy",
    "/cookie-policy/",
    "/subscribe",
    "/subscribe/",
    "/unsubscribe",
    "/unsubscribe/",
    "/rss",
    "/rss/",
    "/feed",
    "/feed/",
    "/sitemap",
    "/sitemap/",
    "/sitemap.xml",
    "/tag",
    "/tag/",
    "/tags",
    "/tags/",
    "/author",
    "/author/",
    "/authors",
    "/authors/",
    "/archive",
    "/archive/",
    "/search",
    "/search/",
    "/category",
    "/category/",
    "/categories",
    "/categories/",
    "/page",
    "/page/",
})


@dataclass(frozen=True)
class SourceRule:
    allowed_sitemap_keywords: tuple[str, ...] = ()
    blocked_sitemap_keywords: tuple[str, ...] = ()
    allowed_article_path_prefixes: tuple[str, ...] = ()
    blocked_article_path_prefixes: tuple[str, ...] = ()
    required_text_keywords: tuple[str, ...] = ()
    blocked_text_keywords: tuple[str, ...] = ()


SOURCE_RULES: dict[str, SourceRule] = {
    # Microsoft — only the security blog is relevant; skip everything else
    "microsoft.com": SourceRule(
        allowed_sitemap_keywords=(
            "security",
            "trust-center",
        ),
        allowed_article_path_prefixes=(
            "/en-us/security/blog/",
            "/security/blog/",
        ),
    ),
    # The Guardian — keep geopolitics/tech, drop lifestyle/sport/culture
    # /sitemap.xml → 404; Guardian serves sitemaps under /sitemaps/
    "theguardian.com": SourceRule(
        blocked_sitemap_keywords=(
            "/sitemap.xml",
        ),
        allowed_article_path_prefixes=(
            "/world/",
            "/politics/",
            "/technology/",
            "/uk-news/",
            "/europe-news/",
            "/global-development/",
        ),
        blocked_article_path_prefixes=(
            "/sport/",
            "/football/",
            "/culture/",
            "/lifeandstyle/",
            "/fashion/",
            "/food/",
            "/travel/",
            "/music/",
            "/film/",
            "/tv-and-radio/",
            "/society/",
        ),
    ),
    # CyberWire — newsletters require auth and return 403; only fetch articles
    "thecyberwire.com": SourceRule(
        blocked_article_path_prefixes=(
            "/newsletters/",
        ),
    ),
    # CyberScoop — block people index, sponsored/special hubs, and show pages
    "cyberscoop.com": SourceRule(
        blocked_article_path_prefixes=(
            "/people/",
            "/special/",
            "/show/",
            "/specials",
        ),
    ),
    # Gizmodo — mixed tech/pop-culture; block non-security sections by path
    "gizmodo.com": SourceRule(
        blocked_article_path_prefixes=(
            "/entertainment/",
            "/science/",
            "/space/",
            "/reviews/",
            "/deals/",
            "/design/",
            "/cars/",
            "/gaming/",
            "/download/",
            "/food/",
            "/health/",
        ),
    ),
    # Techzine — general IT news; block index/navigation pages
    "techzine.eu": SourceRule(
        blocked_article_path_prefixes=(
            "/topstories",
            "/insights",
            "/events/",
            "/whitepapers/",
            "/webinars/",
            "/podcasts/",
        ),
    ),
    # SecurityWeek — block bare index pages that slip through
    "securityweek.com": SourceRule(
        blocked_article_path_prefixes=(
            "/news",
            "/topic/",
        ),
    ),
    # Krebs on Security — block evergreen resource/about pages
    "krebsonsecurity.com": SourceRule(
        blocked_article_path_prefixes=(
            "/about",
            "/cpm",
            "/spam-nation",
            "/banking-on",
            "/tools-for",
            "/password-dos",
            "/all-about-skimmers",
            "/online-banking",
            "/who-is-anna",
            "/early-saintd",
            "/subscribe",
        ),
    ),
    # Dark Reading — block non-article sitemap types not caught by global keywords
    "darkreading.com": SourceRule(
        blocked_sitemap_keywords=(
            "document-archive",
            "generic-content",
            "multi-section-article",
            "news-archive",
            "googlenews",
            "event-archive-index"
        ),
    ),
    # BleepingComputer — block product/deal noise; keep security news sections only
    "bleepingcomputer.com": SourceRule(
        blocked_sitemap_keywords=(
            "forums",
            "topics",
            "tutorials",
            "glossary",
            "startups",
            "static",
        ),
        blocked_article_path_prefixes=(
            "/startups/",
            "/tutorials/",
            "/combofix/",
            "/write-for-bleepingcomputer/",
            "/chanelog/",
            "/welcome-guide/",
            "/glossary/",
            "/forums/",
            "/tag/",
            "/topic/",
            "/rss/feeds/",
            "/sitemap",
            "/microsoft-windows-10-themes/",
            # Commercial/product noise
            "/offer/",
            "/vpn/",
            "/sysadmin/",
            # Non-security news sections
            "/news/gaming/",
            "/news/hardware/",
            "/news/software/",
            "/news/apple/",
            "/news/google/",
            "/news/linux/",
            "/news/mobile/",
            "/news/business/",
            "/news/artificial-intelligence/",
        ),
    ),
    # PaloAlto — domain-specific irrelevant sections
    "paloaltonetworks.com": SourceRule(
        blocked_article_path_prefixes=(
            "/resources/podcasts/",
            "/resources/ebooks/",
            "/prisma/",
            "/cortex/",
            "/why-paloaltonetworks/",
            "/network-security/",
            "/cyberforce/",
            "/cyberfit/",
        )
    ),
    # StrikeReady — domain-specific irrelevant sections
    "strikeready.com": SourceRule(
        blocked_article_path_prefixes=(
            "/usecase/",
            "/platform/",
            "/resources/",
            "/webinars/",
        )
    ),
    # CrowdStrike — falcon-sitemap and root sitemap both 404; only blog sitemaps are valid
    "crowdstrike.com": SourceRule(
        blocked_sitemap_keywords=(
            "falcon-sitemap",
            "sitemap",
        ),
    ),
    # CNN — large general news site; block all non-geopolitical/cyber sections
    "cnn.com": SourceRule(
        blocked_article_path_prefixes=(
            "/entertainment/",
            "/sport/",
            "/style/",
            "/travel/",
            "/health/",
            "/food/",
            "/weather/",
            "/business/markets/",
            "/business/economy/",
            "/opinions/",
            "/videos/",
        ),
        required_text_keywords=(
            "cyber", "hack", "security", "malware", "breach", "vulnerability",
            "espionage", "ransomware", "data leak", "phishing", "surveillance",
        ),
    ),
    # Politico — all articles are /news/ paths with no cyber-specific subdirectory;
    # rely on the cyber gate (Phase 1) for relevance; block newsletters to avoid duplication
    "politico.com": SourceRule(
        blocked_article_path_prefixes=(
            "/newsletters/",
            "/live-updates/",
            "/magazine/",
        ),
    ),
    # CISA — keep advisories, alerts, bulletins, analysis reports, directives; drop careers/events/training
    "cisa.gov": SourceRule(
        allowed_article_path_prefixes=(
            "/news-events/ics-advisories/",
            "/news-events/ics-medical-advisories/",
            "/news-events/alerts/",
            "/news-events/bulletins/",
            "/news-events/cybersecurity-advisories/",
            "/news-events/analysis-reports/",
            "/news-events/directives/",
            "/news-events/news/",
        ),
    ),
    # FBI — only the cyber division is relevant
    "fbi.gov": SourceRule(
        allowed_article_path_prefixes=(
            "/investigate/cyber",
        ),
    ),
    # CSIS — only analysis reports are relevant; filter to cyber/tech/geopolitical intel topics
    "csis.org": SourceRule(
        allowed_article_path_prefixes=(
            "/analysis/",
        ),
        required_text_keywords=(
            "cyber", "hack", "ransomware", "malware", "espionage", "surveillance",
            "intelligence", "disinformation", "information operation", "influence operation",
            "critical infrastructure", "military", "defense", "missile", "nuclear",
            "sanction", "export control", "supply chain", "semiconductor", "technology",
            "drone", "satellite", "space", "election", "warfare", "geopolit",
            "china", "russia", "north korea", "iran", "dprk",
        ),
    ),
    # Securelist — block account/navigation pages and yearly index hubs
    "securelist.com": SourceRule(
        blocked_article_path_prefixes=(
            "/map",
            "/subscription",
            "/preferences",
            "/thank-you",
            "/threat-categories",
            "/user-profile",
            "/all",
        ),
    ),
    # Check Point Research — /sitemap.xml consistently 504s; skip it
    "research.checkpoint.com": SourceRule(
        blocked_sitemap_keywords=(
            "/sitemap.xml",
        ),
    ),
    # CCDCOE Cyber Law — MediaWiki site; block navigation, glossary, and category index pages.
    # All prefixes lowercase — article_filter_reason lowercases the path before matching.
    "cyberlaw.ccdcoe.org": SourceRule(
        blocked_article_path_prefixes=(
            "/wiki/faq",
            "/wiki/people",
            "/wiki/sandbox",
            "/wiki/glossary",
            "/wiki/keywords",
            "/wiki/main_page",
            "/wiki/bibliography",
            "/wiki/template:",
            "/wiki/category:",
            "/wiki/special:",
            "/wiki/help:",
        ),
    ),
    # The Register — block static about/resource pages that appear as articles
    "theregister.com": SourceRule(
        blocked_article_path_prefixes=(
            "/offbeat/about_us",
            "/lectures",
            "/vendor/",
            "/special-reports/",
        ),
    ),
    # Reuters — large general news site; only keep relevant geopolitical/cyber sections
    "reuters.com": SourceRule(
        blocked_sitemap_keywords=(
            "/sports/",
            "/entertainment/",
            "/lifestyle/",
            "/health/",
            "/science/",
            "/markets/",
            "/business/",
            "/sustainability/",
            "/legal/",
        ),
        allowed_article_path_prefixes=(
            "/world/us/",
            "/world/china/",
            "/world/europe/",
            "/world/ukraine-russia-war/",
            "/technology/cybersecurity/",
            "/investigations/",
            "/world/middle-east/",
        ),
    ),
    # Cyber Security News — block web-stories and internal template pages; articles are at root slugs
    "cybersecuritynews.com": SourceRule(
        blocked_article_path_prefixes=(
            "/web-stories/",
            "/tdb_templates/",
        ),
    ),
    # Schneier on Security — block index/archive pages; articles live under /blog/archives/YYYY/MM/
    # The sitemap lastmod date gate (MIN_ARTICLE_DATE) handles year filtering at crawl time,
    # so we only need to block the top-level archive index pages here.
    "schneier.com": SourceRule(
        blocked_article_path_prefixes=(
            "/blog/archives/2005/",
            "/blog/archives/2006/",
            "/blog/archives/2007/",
            "/blog/archives/2008/",
            "/blog/archives/2009/",
            "/blog/archives/2010/",
            "/blog/archives/2011/",
            "/blog/archives/2012/",
            "/blog/archives/2013/",
            "/blog/archives/2014/",
            "/blog/archives/2015/",
            "/blog/archives/2016/",
            "/blog/archives/2017/",
            "/blog/archives/2018/",
            "/blog/archives/2019/",
            "/blog/archives/2020/",
            "/blog/archives/2021/",
            "/blog/archives/2022/",
        ),
    ),
}

GLOBAL_BLOCKED_SITEMAP_KEYWORDS: frozenset[str] = frozenset({
    # Media types — never contain text articles
    "video", "podcast", "slideshow", "audio", "gallery", "image", "picture",
    # Author/contributor index pages
    "author", "contributor",
    # Non-editorial content
    "press-release", "pressrelease",
    "advertis", "sponsor", "partner",
    # Paid / branded content hubs
    "/plus/", "-plj-",
    # Static assets / downloads
    "download", "label-sitemap",
    # Infographic / data viz pages
    "graphic",
    # Topic/tag index pages (distinct from article sitemaps)
    "topic-sitemap",
})


def _normalize_domain(domain: str | None) -> str:
    if not domain:
        return ""
    return domain.lower().removeprefix("www.")


def _get_rule(source_domain: str | None) -> SourceRule:
    normalized = _normalize_domain(source_domain)
    if not normalized:
        return SourceRule()

    if normalized in SOURCE_RULES:
        return SOURCE_RULES[normalized]

    for rule_domain, rule in SOURCE_RULES.items():
        if normalized.endswith(f".{rule_domain}"):
            return rule

    return SourceRule()


def _contains_any(text: str, keywords: tuple[str, ...]) -> bool:
    return any(keyword in text for keyword in keywords)


def _is_globally_blocked(path: str) -> bool:
    # Exact match only — avoids blocking /about/threat-actors style paths
    return path in GLOBAL_BLOCKED_PATHS or path.rstrip("/") in GLOBAL_BLOCKED_PATHS


def sitemap_filter_reason(
    sitemap_url: str,
    source_domain: str | None,
) -> str | None:
    rule = _get_rule(source_domain)
    candidate = sitemap_url.lower()

    if _contains_any(candidate, GLOBAL_BLOCKED_SITEMAP_KEYWORDS):
        return "blocked sitemap keyword (global)"

    if (
        rule.blocked_sitemap_keywords
        and _contains_any(candidate, rule.blocked_sitemap_keywords)
    ):
        return "blocked sitemap keyword"

    if (
        rule.allowed_sitemap_keywords
        and not _contains_any(candidate, rule.allowed_sitemap_keywords)
    ):
        return "sitemap URL does not match allowed keywords"

    return None


def article_filter_reason(
    url: str,
    title: str | None,
    summary: str | None,
    source_domain: str | None,
) -> str | None:
    path = urlparse(url).path.lower() or "/"

    if _is_globally_blocked(path):
        return "blocked by global path filter"

    rule = _get_rule(source_domain)

    path_slash = path if path.endswith("/") else path + "/"
    if (
        rule.blocked_article_path_prefixes
        and any(path_slash.startswith(prefix) for prefix in rule.blocked_article_path_prefixes)
    ):
        return "blocked article path"

    if (
        rule.allowed_article_path_prefixes
        and not any(
            path_slash.startswith(prefix) for prefix in rule.allowed_article_path_prefixes
        )
    ):
        return "article path is outside allowed scope"

    text = f"{title or ''} {summary or ''}".strip().lower()

    if text:
        if (
            rule.blocked_text_keywords
            and _contains_any(text, rule.blocked_text_keywords)
        ):
            return "blocked text keyword"

        if (
            rule.required_text_keywords
            and not _contains_any(text, rule.required_text_keywords)
        ):
            return "text does not match required keywords"

    return None
