"""Structured IOC-feed collectors.

No-auth feeds (CISA KEV, Spamhaus DROP) work out of the box. The abuse.ch
feeds (Feodo Tracker, ThreatFox, URLhaus) need a free Auth-Key in
INTEL_ABUSECH_AUTHKEY and are otherwise skipped.
"""

import json
import logging
from datetime import datetime, timezone

from curl_cffi import requests

from ..config import ABUSECH_AUTHKEY, REQUEST_TIMEOUT
from .base import FeedIoc

logger = logging.getLogger(__name__)


def _get(url: str, headers: dict | None = None):
    return requests.get(
        url, impersonate="chrome", timeout=REQUEST_TIMEOUT, headers=headers
    )


def _parse_date(value: str | None):
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(value[:19], fmt).replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            continue
    return None


class CisaKevCollector:
    """CISA Known Exploited Vulnerabilities — CVEs confirmed exploited."""

    name = "cisa-kev"
    URL = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )

    def available(self) -> bool:
        return True

    def collect(self) -> list[FeedIoc]:
        resp = _get(self.URL)
        if resp.status_code != 200:
            raise RuntimeError(f"CISA KEV HTTP {resp.status_code}")
        data = resp.json()
        out = []
        for v in data.get("vulnerabilities", []):
            cve = (v.get("cveID") or "").upper()
            if not cve.startswith("CVE-"):
                continue
            ransomware = v.get("knownRansomwareCampaignUse") == "Known"
            out.append(
                FeedIoc(
                    type="cve",
                    value=cve,
                    threat_type="exploited",
                    malware="ransomware" if ransomware else None,
                    confidence=100,
                    reference=v.get("notes") or None,
                    tags=[v.get("vendorProject"), v.get("product")],
                    first_seen=_parse_date(v.get("dateAdded")),
                )
            )
        return out


class SpamhausDropCollector:
    """Spamhaus DROP — netblocks controlled by threat actors."""

    name = "spamhaus-drop"
    URL = "https://www.spamhaus.org/drop/drop_v4.json"

    def available(self) -> bool:
        return True

    def collect(self) -> list[FeedIoc]:
        resp = _get(self.URL)
        if resp.status_code != 200:
            raise RuntimeError(f"Spamhaus DROP HTTP {resp.status_code}")
        out = []
        for line in resp.text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            cidr = row.get("cidr")
            if not cidr:
                continue  # metadata line
            out.append(
                FeedIoc(
                    type="ipv4-cidr",
                    value=cidr,
                    threat_type="hostile-network",
                    confidence=90,
                    reference=row.get("sblid"),
                )
            )
        return out


class _AbuseChCollector:
    """Shared availability gate for abuse.ch feeds (need an Auth-Key)."""

    def available(self) -> bool:
        return bool(ABUSECH_AUTHKEY)

    def _headers(self) -> dict:
        return {"Auth-Key": ABUSECH_AUTHKEY}


class FeodoTrackerCollector(_AbuseChCollector):
    """abuse.ch Feodo Tracker — active botnet C2 IPs."""

    name = "feodo-tracker"
    URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

    def collect(self) -> list[FeedIoc]:
        resp = _get(self.URL, headers=self._headers())
        if resp.status_code != 200:
            raise RuntimeError(f"Feodo Tracker HTTP {resp.status_code}")
        out = []
        for row in resp.json():
            ip = row.get("ip_address")
            if not ip:
                continue
            out.append(
                FeedIoc(
                    type="ipv4",
                    value=ip,
                    malware=row.get("malware"),
                    threat_type="c2",
                    confidence=85,
                    reference=f"port {row.get('port')}",
                    first_seen=_parse_date(row.get("first_seen")),
                )
            )
        return out


class ThreatFoxCollector(_AbuseChCollector):
    """abuse.ch ThreatFox — recent malware-tagged IOCs (last day)."""

    name = "threatfox"
    URL = "https://threatfox-api.abuse.ch/api/v1/"
    _MAP = {
        "ip:port": "ipv4",
        "domain": "domain",
        "url": "url",
        "md5_hash": "md5",
        "sha1_hash": "sha1",
        "sha256_hash": "sha256",
    }

    def collect(self) -> list[FeedIoc]:
        resp = requests.post(
            self.URL,
            impersonate="chrome",
            timeout=REQUEST_TIMEOUT,
            headers=self._headers(),
            json={"query": "get_iocs", "days": 1},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"ThreatFox HTTP {resp.status_code}")
        out = []
        for row in resp.json().get("data", []):
            ntype = self._MAP.get(row.get("ioc_type"))
            value = row.get("ioc")
            if not ntype or not value:
                continue
            if ntype == "ipv4" and ":" in value:
                value = value.split(":", 1)[0]
            out.append(
                FeedIoc(
                    type=ntype,
                    value=value,
                    malware=row.get("malware_printable"),
                    threat_type=row.get("threat_type"),
                    confidence=int(row.get("confidence_level") or 75),
                    reference=row.get("reference"),
                    tags=row.get("tags"),
                    first_seen=_parse_date(row.get("first_seen")),
                )
            )
        return out


class UrlHausCollector(_AbuseChCollector):
    """abuse.ch URLhaus — recently reported malicious URLs."""

    name = "urlhaus"
    URL = "https://urlhaus.abuse.ch/downloads/json_recent/"

    def collect(self) -> list[FeedIoc]:
        resp = _get(self.URL, headers=self._headers())
        if resp.status_code != 200:
            raise RuntimeError(f"URLhaus HTTP {resp.status_code}")
        out = []
        for entries in resp.json().values():
            for row in entries:
                url = row.get("url")
                if not url:
                    continue
                out.append(
                    FeedIoc(
                        type="url",
                        value=url,
                        threat_type=row.get("threat"),
                        confidence=80,
                        reference=row.get("urlhaus_reference"),
                        tags=row.get("tags"),
                        first_seen=_parse_date(row.get("dateadded")),
                    )
                )
        return out
