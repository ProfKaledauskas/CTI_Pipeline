import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent

FEED_FILE = Path(
    os.getenv("INTEL_FEED_FILE", str(BASE_DIR / "Resources" / "working_sources.txt"))
)

SITEMAP_SOURCE_FILE = Path(
    os.getenv("INTEL_SITEMAP_SOURCE_FILE", str(BASE_DIR / "Resources" / "urls_without_rss.txt"))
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
        f"password={DB_PASSWORD}"
    ),
)

REQUEST_TIMEOUT = int(os.getenv("INTEL_REQUEST_TIMEOUT", "20"))
IMPERSONATE = os.getenv("INTEL_IMPERSONATE", "chrome")
MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN = float(os.getenv("MIN_SECONDS_BETWEEN_REQUESTS_PER_DOMAIN", "1.0"))
FEED_FETCH_INTERVAL_SECONDS = 1800
SITEMAP_FETCH_INTERVAL_SECONDS = 21600
SITEMAP_DISCOVERY_INTERVAL_SECONDS = 86400

# 0 = no limit
MAX_SITEMAP_URLS_PER_SOURCE = int(os.getenv("INTEL_MAX_SITEMAP_URLS_PER_SOURCE", "0"))
MAX_PLAINTEXT_URLS_PER_SITEMAP = int(os.getenv("INTEL_MAX_PLAINTEXT_URLS_PER_SITEMAP", "0"))

# 0 = process all pending
ENRICH_LIMIT_PER_RUN = int(os.getenv("INTEL_ENRICH_LIMIT_PER_RUN", "0"))
CATEGORIZE_LIMIT_PER_RUN = int(os.getenv("INTEL_CATEGORIZE_LIMIT_PER_RUN", "0"))

MIN_ARTICLE_LENGTH = int(os.getenv("INTEL_MIN_ARTICLE_LENGTH", "200"))

LOG_LEVEL = os.getenv("INTEL_LOG_LEVEL", "INFO")

MITRE_BUNDLE_PATH = Path(
    os.getenv("INTEL_MITRE_BUNDLE_PATH", str(BASE_DIR / "data" / "enterprise-attack.json"))
)
MITRE_BUNDLE_URL = os.getenv(
    "INTEL_MITRE_BUNDLE_URL",
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
)
# Re-download bundle if older than this many days (0 = never refresh automatically)
MITRE_BUNDLE_MAX_AGE_DAYS = int(os.getenv("INTEL_MITRE_BUNDLE_MAX_AGE_DAYS", "30"))

OPENCTI_URL=os.getenv("OPENCTI_URL")
OPENCTI_TOKEN=os.getenv("OPENCTI_TOKEN")