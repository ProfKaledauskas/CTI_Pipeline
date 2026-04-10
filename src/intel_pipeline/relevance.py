from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class SourceRule:
    allowed_sitemap_keywords: tuple[str, ...] = ()
    blocked_sitemap_keywords: tuple[str, ...] = ()
    allowed_article_path_prefixes: tuple[str, ...] = ()
    
    blocked_article_path_prefixes: tuple[str, ...] = ()
    required_text_keywords: tuple[str, ...] = ()
    blocked_text_keywords: tuple[str, ...] = ()


SOURCE_RULES: dict[str, SourceRule] = {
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
    "theguardian.com": SourceRule(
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
}


def _normalize_domain(domain: str | None) -> str:
    if not domain:
        return ""
    return domain.lower().removeprefix("www.")


def _get_rule(source_domain: str | None) -> SourceRule | None:
    normalized = _normalize_domain(source_domain)
    if not normalized:
        return None

    if normalized in SOURCE_RULES:
        return SOURCE_RULES[normalized]

    for rule_domain, rule in SOURCE_RULES.items():
        if normalized.endswith(f".{rule_domain}"):
            return rule

    return None


def _contains_any(text: str, keywords: tuple[str, ...]) -> bool:
    return any(keyword in text for keyword in keywords)


def sitemap_filter_reason(
    sitemap_url: str,
    source_domain: str | None,
) -> str | None:
    rule = _get_rule(source_domain)
    if rule is None:
        return None

    candidate = sitemap_url.lower()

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
    rule = _get_rule(source_domain)
    if rule is None:
        return None

    path = urlparse(url).path.lower() or "/"

    if (
        rule.blocked_article_path_prefixes
        and any(path.startswith(prefix) for prefix in rule.blocked_article_path_prefixes)
    ):
        return "blocked article path"

    if (
        rule.allowed_article_path_prefixes
        and not any(
            path.startswith(prefix) for prefix in rule.allowed_article_path_prefixes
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