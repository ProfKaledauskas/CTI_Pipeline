"""CVE enrichment: EPSS exploit probability (FIRST.org) + CISA KEV flag.

A CVE we extracted from an article becomes far more actionable once we know
whether it is actively exploited (KEV) and its exploit probability (EPSS).
NVD CVSS is optional (rate-limited); left out unless a key is configured.
"""

import logging

from curl_cffi import requests

from ..config import CVE_ENRICH_MAX_AGE_DAYS, REQUEST_TIMEOUT
from ..db import (
    cves_in_kev,
    get_cves_needing_enrichment,
    upsert_cve_enrichment,
)

logger = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
_EPSS_BATCH = 100
_MAX_PER_RUN = 2000


def fetch_epss(cves: list[str]) -> dict[str, tuple[float, float]]:
    """Return {cve: (epss, percentile)} for a batch of CVEs (no auth)."""
    scores: dict[str, tuple[float, float]] = {}
    for start in range(0, len(cves), _EPSS_BATCH):
        chunk = cves[start : start + _EPSS_BATCH]
        try:
            resp = requests.get(
                EPSS_URL,
                params={"cve": ",".join(chunk)},
                impersonate="chrome",
                timeout=REQUEST_TIMEOUT,
            )
            if resp.status_code != 200:
                logger.warning("EPSS HTTP %s", resp.status_code)
                continue
            for row in resp.json().get("data", []):
                cve = row.get("cve")
                if cve:
                    scores[cve] = (
                        float(row.get("epss") or 0.0),
                        float(row.get("percentile") or 0.0),
                    )
        except Exception:
            logger.exception("EPSS fetch failed for a batch")
    return scores


def enrich_cves(pool) -> int:
    """Enrich stale/new CVE indicators with EPSS + KEV. Returns count."""
    with pool.connection() as conn:
        cves = get_cves_needing_enrichment(
            conn, CVE_ENRICH_MAX_AGE_DAYS, _MAX_PER_RUN
        )
    if not cves:
        return 0

    epss = fetch_epss(cves)
    with pool.connection() as conn:
        kev = cves_in_kev(conn, cves)
        records = []
        for cve in cves:
            score = epss.get(cve)
            records.append(
                {
                    "cve": cve,
                    "epss": score[0] if score else None,
                    "epss_percentile": score[1] if score else None,
                    "in_kev": cve in kev,
                }
            )
        upsert_cve_enrichment(conn, records)
    logger.info(
        "CVE enrichment: %s CVEs (%s with EPSS, %s in KEV)",
        len(cves),
        len(epss),
        len(kev),
    )
    return len(cves)
