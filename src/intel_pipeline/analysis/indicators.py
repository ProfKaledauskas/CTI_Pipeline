import re

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
IP_RE = re.compile(
    r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"
)
EMAIL_RE = re.compile(
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    re.IGNORECASE,
)
HASH_RE = re.compile(
    r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b"
)


def extract_indicators(text: str) -> dict:
    if not text:
        return {
            "cves": [],
            "ips": [],
            "emails": [],
            "hashes": [],
        }

    return {
        "cves": sorted(set(m.upper() for m in CVE_RE.findall(text))),
        "ips": sorted(set(IP_RE.findall(text))),
        "emails": sorted(set(EMAIL_RE.findall(text))),
        "hashes": sorted(set(HASH_RE.findall(text))),
    }
