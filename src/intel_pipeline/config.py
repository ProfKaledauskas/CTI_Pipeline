import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent.parent

# Load repo-root .env for local runs (Docker also injects it via env_file).
# Existing environment variables win, so container config isn't overridden.
load_dotenv(BASE_DIR / ".env")

FEED_FILE = Path(
    os.getenv(
        "INTEL_FEED_FILE", str(BASE_DIR / "Resources" / "working_sources.txt")
    )
)

SITEMAP_SOURCE_FILE = Path(
    os.getenv(
        "INTEL_SITEMAP_SOURCE_FILE",
        str(BASE_DIR / "Resources" / "urls_without_rss.txt"),
    )
)

DB_HOST = os.getenv("INTEL_DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("INTEL_DB_PORT", "5432"))
DB_NAME = os.getenv("INTEL_DB_NAME", "intel_pipeline")
DB_USER = os.getenv("INTEL_DB_USER", "intel")
DB_PASSWORD = os.getenv("INTEL_DB_PASSWORD", "intel")

DATABASE_DSN = os.getenv(
    "INTEL_DATABASE_DSN",
    (
        f"host={DB_HOST} "
        f"port={DB_PORT} "
        f"dbname={DB_NAME} "
        f"user={DB_USER} "
        f"password={DB_PASSWORD} "
        f"sslmode=disable"
    ),
)

REQUEST_TIMEOUT = int(os.getenv("INTEL_REQUEST_TIMEOUT", "20"))
IMPERSONATE = os.getenv("INTEL_IMPERSONATE", "chrome")
MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN = float(
    os.getenv("MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN", "1.0")
)


def _parse_rate_limit_overrides(raw: str) -> dict[str, float]:
    """Parse "domain=seconds" pairs separated by commas into a dict."""
    overrides: dict[str, float] = {}
    for pair in raw.split(","):
        domain, sep, seconds = pair.strip().partition("=")
        if not sep:
            continue
        try:
            overrides[domain.strip().lower()] = float(seconds)
        except ValueError:
            continue
    return overrides


# Per-domain spacing overrides for the rate limiter, as "domain=seconds"
# pairs separated by commas. BleepingComputer serves HTTP 429 at the
# default 1s spacing, so it gets extra room; Reddit's logged-out .rss lane
# throttles hard on rapid succession, so its 9 subreddit feeds are spaced
# well apart (they all share the reddit.com domain).
RATE_LIMIT_OVERRIDES = _parse_rate_limit_overrides(
    os.getenv(
        "INTEL_RATE_LIMIT_OVERRIDES",
        "www.bleepingcomputer.com=10,reddit.com=30",
    )
)

# Headless-browser fallback (Patchright) for articles the plain HTTP
# client cannot fetch: WAF 403s, challenge pages served with HTTP 200,
# and client-side-rendered pages that extract to (near-)empty text.
# Set INTEL_BROWSER_ENGINE=camoufox to escalate to the hardened Firefox
# build (requires the optional "camoufox" package).
BROWSER_FALLBACK_ENABLED = os.getenv("INTEL_BROWSER_FALLBACK", "1") != "0"
BROWSER_ENGINE = os.getenv("INTEL_BROWSER_ENGINE", "chromium")
BROWSER_TIMEOUT = int(os.getenv("INTEL_BROWSER_TIMEOUT", "45"))
BROWSER_CHALLENGE_WAIT_SECONDS = float(
    os.getenv("INTEL_BROWSER_CHALLENGE_WAIT", "4.0")
)
BROWSER_CHALLENGE_RETRIES = int(
    os.getenv("INTEL_BROWSER_CHALLENGE_RETRIES", "3")
)

# Reddit OAuth (app-only / client_credentials). Reddit blocks unauthenticated
# .rss access, so subreddit feeds are fetched through the API instead. Create
# a "script" app at https://www.reddit.com/prefs/apps to get the id/secret.
# Feeds stay inert until both are set.
REDDIT_CLIENT_ID = os.getenv("INTEL_REDDIT_CLIENT_ID", "")
REDDIT_CLIENT_SECRET = os.getenv("INTEL_REDDIT_CLIENT_SECRET", "")
REDDIT_USER_AGENT = os.getenv(
    "INTEL_REDDIT_USER_AGENT",
    "python:cti-pipeline:1.0 (threat-intel aggregator)",
)

# IOC extraction (iocsearcher). Social-media handles (Twitter/GitHub/etc.)
# are extracted but off by default — they are noise for most CTI. Flip on to
# emit them as observables (e.g. for actor profiling).
INDICATOR_SOCIAL_HANDLES = (
    os.getenv("INTEL_INDICATOR_SOCIAL_HANDLES", "0") == "1"
)
# Benign domains/emails to drop from extracted IOCs (a domain that is a cited
# source, not an indicator). Merged at runtime with the tracked feed domains.
ALLOWLIST_DOMAINS_FILE = Path(
    os.getenv(
        "INTEL_ALLOWLIST_DOMAINS_FILE",
        str(BASE_DIR / "Resources" / "allowlist_domains.txt"),
    )
)
# Actor aliases that are also common words/products (chromium, cobalt, ...);
# dropped from group matching to cut false positives. Min alias length also
# guards against short/ambiguous tokens.
AMBIGUOUS_ALIASES_FILE = Path(
    os.getenv(
        "INTEL_AMBIGUOUS_ALIASES_FILE",
        str(BASE_DIR / "Resources" / "ambiguous_aliases.txt"),
    )
)
MIN_ALIAS_LENGTH = int(os.getenv("INTEL_MIN_ALIAS_LENGTH", "4"))
# Bare sector keywords that are also common words (gas, oil, police, ...);
# dropped from sector matching to cut false positives. Each affected sector
# keeps more specific multi-word variants so real mentions still match.
AMBIGUOUS_SECTOR_KEYWORDS_FILE = Path(
    os.getenv(
        "INTEL_AMBIGUOUS_SECTOR_KEYWORDS_FILE",
        str(BASE_DIR / "Resources" / "ambiguous_sector_keywords.txt"),
    )
)

FEED_FETCH_INTERVAL_SECONDS = 1800
SITEMAP_FETCH_INTERVAL_SECONDS = 21600
SITEMAP_DISCOVERY_INTERVAL_SECONDS = 86400

# 0 = no limit
MAX_SITEMAP_URLS_PER_SOURCE = int(
    os.getenv("INTEL_MAX_SITEMAP_URLS_PER_SOURCE", "0")
)
MAX_PLAINTEXT_URLS_PER_SITEMAP = int(
    os.getenv("INTEL_MAX_PLAINTEXT_URLS_PER_SITEMAP", "0")
)

# 0 = process all pending
ENRICH_LIMIT_PER_RUN = int(os.getenv("INTEL_ENRICH_LIMIT_PER_RUN", "0"))
# Each enrich batch atomically CLAIMS the rows it selects (stamps
# articles.enrich_claimed_at) so the other enrich workers skip in-flight rows
# even after the SKIP LOCKED row lock releases. A claim older than this many
# seconds is treated as abandoned (a crashed worker) and becomes reclaimable.
# Must comfortably exceed the time to process one batch.
ENRICH_CLAIM_LEASE_SECONDS = int(
    os.getenv("INTEL_ENRICH_CLAIM_LEASE_SECONDS", "1800")
)
CATEGORIZE_LIMIT_PER_RUN = int(
    os.getenv("INTEL_CATEGORIZE_LIMIT_PER_RUN", "0")
)

MIN_ARTICLE_LENGTH = int(os.getenv("INTEL_MIN_ARTICLE_LENGTH", "200"))

# Fuzzy near-duplicate detection (SimHash). Two articles within this Hamming
# distance (of 64 bits) are treated as the same story; the later one is folded
# into the earlier as a duplicate. 0 disables.
NEAR_DUP_ENABLED = os.getenv("INTEL_NEAR_DUP_ENABLED", "1") != "0"
SIMHASH_MAX_DISTANCE = int(os.getenv("INTEL_SIMHASH_MAX_DISTANCE", "3"))

LOG_LEVEL = os.getenv("INTEL_LOG_LEVEL", "INFO")

MITRE_BUNDLE_PATH = Path(
    os.getenv(
        "INTEL_MITRE_BUNDLE_PATH",
        str(BASE_DIR / "data" / "enterprise-attack.json"),
    )
)
MITRE_BUNDLE_URL = os.getenv(
    "INTEL_MITRE_BUNDLE_URL",
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
)
# Re-download bundle if older than this many days
# (0 = never refresh automatically)
MITRE_BUNDLE_MAX_AGE_DAYS = int(
    os.getenv("INTEL_MITRE_BUNDLE_MAX_AGE_DAYS", "30")
)

OPENCTI_URL = os.getenv("OPENCTI_URL")
OPENCTI_TOKEN = os.getenv("OPENCTI_TOKEN")

# STIX export of enriched articles.
#   none    - disabled (default; nothing runs)
#   file    - write bundles to STIX_EXPORT_DIR (works offline, load anywhere)
#   opencti - push to OpenCTI (needs OPENCTI_URL/TOKEN; connector TBD)
STIX_EXPORT_MODE = os.getenv("INTEL_STIX_EXPORT_MODE", "none")
STIX_EXPORT_DIR = Path(
    os.getenv("INTEL_STIX_EXPORT_DIR", str(BASE_DIR / "data" / "stix_bundles"))
)
# Articles with no extractable STIX content: skip vs emit a minimal Report.
STIX_SKIP_EMPTY = os.getenv("INTEL_STIX_SKIP_EMPTY", "1") != "0"
STIX_EXPORT_BATCH = int(os.getenv("INTEL_STIX_EXPORT_BATCH", "50"))
STIX_EXPORT_INTERVAL_SECONDS = int(
    os.getenv("INTEL_STIX_EXPORT_INTERVAL_SECONDS", "300")
)

# Structured IOC feeds (CISA KEV, abuse.ch, Spamhaus, ...): pre-typed, labeled
# indicators that skip article enrichment and land straight in the indicators
# tables as high-confidence data. No-auth feeds run out of the box; abuse.ch
# feeds (ThreatFox/URLhaus/Feodo) activate when INTEL_ABUSECH_AUTHKEY is set.
IOC_FEEDS_ENABLED = os.getenv("INTEL_IOC_FEEDS_ENABLED", "1") != "0"
IOC_FEED_INTERVAL_SECONDS = int(
    os.getenv("INTEL_IOC_FEED_INTERVAL_SECONDS", "3600")
)

# Incident clustering: group articles describing the same event/campaign via
# union-find over shared strong IOCs (hashes/IPs/domains/URLs) and actor+CVE
# overlap, only linking articles within INCIDENT_WINDOW_DAYS of each other. An
# IOC cited by more than INCIDENT_MAX_IOC_FANOUT articles is treated as too
# generic to link on. Recomputed on INCIDENT_INTERVAL_SECONDS.
INCIDENT_CLUSTERING_ENABLED = (
    os.getenv("INTEL_INCIDENT_CLUSTERING_ENABLED", "1") != "0"
)
INCIDENT_WINDOW_DAYS = int(os.getenv("INTEL_INCIDENT_WINDOW_DAYS", "14"))
INCIDENT_MAX_IOC_FANOUT = int(
    os.getenv("INTEL_INCIDENT_MAX_IOC_FANOUT", "60")
)
INCIDENT_INTERVAL_SECONDS = int(
    os.getenv("INTEL_INCIDENT_INTERVAL_SECONDS", "10800")
)

# CVE enrichment: EPSS exploit-probability (FIRST.org, batch, no auth) + a
# known-exploited flag from our CISA KEV feed. NVD CVSS is optional and slow
# (rate-limited); leave INTEL_NVD_API_KEY empty to skip it.
CVE_ENRICH_ENABLED = os.getenv("INTEL_CVE_ENRICH_ENABLED", "1") != "0"
CVE_ENRICH_MAX_AGE_DAYS = int(os.getenv("INTEL_CVE_ENRICH_MAX_AGE_DAYS", "7"))
NVD_API_KEY = os.getenv("INTEL_NVD_API_KEY", "")

# NVD CVSS enrichment. NVD serves one CVE per request and is rate-limited
# (5 req / 30s without a key, 50 with one), so CVSS severity is filled in as a
# gradual trickle across runs, highest-risk CVEs (KEV/EPSS) first. Set
# INTEL_NVD_API_KEY to speed it up; INTEL_NVD_CVSS_ENABLED=0 to skip entirely.
NVD_CVSS_ENABLED = os.getenv("INTEL_NVD_CVSS_ENABLED", "1") != "0"
NVD_MAX_PER_RUN = int(os.getenv("INTEL_NVD_MAX_PER_RUN", "150"))
ABUSECH_AUTHKEY = os.getenv("INTEL_ABUSECH_AUTHKEY", "")

# ── AI labeling (topics / relevance / sector / country) ──────────────────────
# When enabled, enrichment labels each article with one OpenRouter call instead
# of the keyword classifiers. Topics are still the relevance gate; actor groups
# still come from MITRE. The keyword code stays as the disabled-mode path.
# Model is OpenRouter's "vendor/model" slug (openai-compatible chat endpoint).
AI_LABELING_ENABLED = os.getenv("INTEL_AI_LABELING_ENABLED", "0") != "0"
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")
OPENROUTER_BASE_URL = os.getenv(
    "INTEL_OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
)
AI_LABEL_MODEL = os.getenv("INTEL_AI_LABEL_MODEL", "openai/gpt-4o-mini")
# Article text is truncated before sending — labeling rarely needs the tail,
# and it caps per-call input cost (~4 chars/token).
AI_LABEL_MAX_CHARS = int(os.getenv("INTEL_AI_LABEL_MAX_CHARS", "6000"))
AI_LABEL_TIMEOUT = int(os.getenv("INTEL_AI_LABEL_TIMEOUT", "30"))
AI_LABEL_MAX_RETRIES = int(os.getenv("INTEL_AI_LABEL_MAX_RETRIES", "3"))
AI_LABEL_BACKOFF = float(os.getenv("INTEL_AI_LABEL_BACKOFF", "2.0"))
# Enrich failures park the article as 'pending'; a re-label pass retries it up
# to this many total attempts before leaving it parked.
AI_LABEL_MAX_ATTEMPTS = int(os.getenv("INTEL_AI_LABEL_MAX_ATTEMPTS", "5"))
AI_RELABEL_INTERVAL_SECONDS = int(
    os.getenv("INTEL_AI_RELABEL_INTERVAL_SECONDS", "900")
)
AI_RELABEL_LIMIT_PER_RUN = int(
    os.getenv("INTEL_AI_RELABEL_LIMIT_PER_RUN", "50")
)

# AI-written incident descriptions (one cheap call per NEW/changed cluster;
# cached by membership hash across recomputes). Defaults to whatever the
# labeling flag is. The per-run cap bounds a cold first recompute.
AI_INCIDENT_SUMMARY_ENABLED = (
    os.getenv("INTEL_AI_INCIDENT_SUMMARY_ENABLED", "").strip().lower()
    not in ("0", "false", "no")
    if os.getenv("INTEL_AI_INCIDENT_SUMMARY_ENABLED", "").strip()
    else AI_LABELING_ENABLED
)
AI_INCIDENT_SUMMARY_MAX_PER_RUN = int(
    os.getenv("INTEL_AI_INCIDENT_SUMMARY_MAX_PER_RUN", "250")
)
