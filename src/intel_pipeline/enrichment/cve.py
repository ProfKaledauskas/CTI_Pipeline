"""CVE enrichment: EPSS exploit probability (FIRST.org) + CISA KEV flag, plus
an optional NVD CVSS severity trickle.

A CVE we extracted from an article becomes far more actionable once we know
whether it is actively exploited (KEV), its exploit probability (EPSS), and its
CVSS severity. EPSS/KEV are fast batch lookups; CVSS comes from NVD one CVE at
a time under a tight rate limit, so it is filled in gradually across runs.
"""

import logging
import time

from curl_cffi import requests

from ..config import (
    CVE_ENRICH_MAX_AGE_DAYS,
    NVD_API_KEY,
    NVD_CVSS_ENABLED,
    NVD_MAX_PER_RUN,
    REQUEST_TIMEOUT,
)
from ..db import (
    cves_in_kev,
    get_cves_needing_cvss,
    get_cves_needing_enrichment,
    update_cve_cvss,
    upsert_cve_enrichment,
)

logger = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
_EPSS_BATCH = 100
_MAX_PER_RUN = 2000

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# Spacing between NVD requests: ~50/30s with a key, ~5/30s without.
_NVD_DELAY_KEY = 0.7
_NVD_DELAY_NOKEY = 6.5


class NvdThrottled(Exception):
    """NVD returned 403/429 — stop the run rather than hammering the API."""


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


def fetch_nvd_cvss(
    cve: str, api_key: str = ""
) -> tuple[float, str | None] | None:
    """Return (base_score, severity) for a CVE from NVD, or None if it has no
    CVSS data. Raises NvdThrottled on 403/429 so the caller can back off.

    Prefers CVSS v3.1, then v3.0, then v2.
    """
    # No browser impersonation: NVD serves its HTML landing page to requests
    # that send a browser Accept header. A plain JSON request is what works.
    headers = {"Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key
    resp = requests.get(
        NVD_URL,
        params={"cveId": cve},
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )
    if resp.status_code in (403, 429):
        raise NvdThrottled(str(resp.status_code))
    if resp.status_code != 200:
        return None

    vulns = resp.json().get("vulnerabilities") or []
    if not vulns:
        return None
    metrics = vulns[0].get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not entries:
            continue
        entry = entries[0]
        data = entry.get("cvssData", {})
        score = data.get("baseScore")
        if score is None:
            continue
        # v3 severity is on cvssData; v2 severity is on the entry itself.
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        return float(score), (severity or None)
    return None


def enrich_nvd_cvss(pool) -> int:
    """Trickle CVSS severity from NVD onto tracked CVEs that lack it. Returns
    the number newly scored. Stops early (kept for next run) if NVD throttles.
    """
    if not NVD_CVSS_ENABLED:
        return 0
    with pool.connection() as conn:
        cves = get_cves_needing_cvss(conn, NVD_MAX_PER_RUN)
    if not cves:
        return 0

    delay = _NVD_DELAY_KEY if NVD_API_KEY else _NVD_DELAY_NOKEY
    scored = 0
    for i, cve in enumerate(cves):
        if i:
            time.sleep(delay)
        try:
            result = fetch_nvd_cvss(cve, NVD_API_KEY)
        except NvdThrottled as exc:
            logger.warning(
                "NVD throttled (HTTP %s) after %s CVEs; resuming next run",
                exc,
                scored,
            )
            break
        except Exception:
            logger.exception("NVD fetch failed for %s", cve)
            continue
        if result is None:
            continue
        with pool.connection() as conn:
            update_cve_cvss(conn, cve, result[0], result[1])
        scored += 1

    if scored:
        logger.info("NVD CVSS: scored %s CVEs", scored)
    return scored
