import re

# Domains that publish exclusively cyber/security content.
# Articles from these sources skip the relevance gate entirely — applying it
# would waste cycles and risk false negatives on niche technical write-ups.
EXEMPT_DOMAINS: frozenset[str] = frozenset({
    "krebsonsecurity.com",
    "thehackernews.com",
    "bleepingcomputer.com",
    "thecyberexpress.com",
    "securityweek.com",
    "hackread.com",
    "cyberscoop.com",
    "cybersecuritynews.com",
    "thecyberwire.com",
    "cisomag.com",
    "darkreading.com",
    "infosecurity-magazine.com",
    "securityaffairs.com",
    "therecord.media",
    "research.checkpoint.com",
    "securelist.com",
    "unit42.paloaltonetworks.com",
    "welivesecurity.com",
    "osint-news.com",
    "itsecuritynews.info",
    "cyberlaw.ccdcoe.org",
    "levelblue.com",
    "strikeready.com",
    "hackread.com",
})

# Terms that reliably indicate cyber/security relevance.
# Ordered loosely from most-specific to most-general so the fast path
# (any() short-circuits on first match) hits common terms quickly.
_CYBER_TERMS: list[str] = [
    # Attack types & malware families
    "ransomware", "malware", "spyware", "trojan", "rootkit", "botnet",
    "keylogger", "infostealer", "stealer", "dropper", "loader", "backdoor",
    "worm", "exploit", "exploited", "exploitation", "payload", "shellcode",
    "obfuscat", "evasion", "sandbox",
    # Hacking / intrusion general terms
    "hack", "hacker", "hacking", "hacked",
    # Threat actor / campaign language
    "threat actor", "threat group", "apt ", "nation-state", "nation state",
    "espionage", "cyber espionage", "hacktivist", "ransomware group",
    "access broker", "initial access", "lateral movement", "persistence",
    "command and control", "c2 server", "c&c",
    # Incident & vulnerability types
    "vulnerability", "zero-day", "zero day", "cve-", "patch tuesday",
    "security advisory", "bug bounty", "vulnerability disclosure",
    "privilege escalation", "remote code execution", "rce",
    "sql injection", "cross-site scripting", "xss", "ssrf", "path traversal",
    "buffer overflow", "use-after-free", "arbitrary code",
    "data breach", "data leak", "data exfiltrat", "data theft",
    "credential", "password spray", "brute force", "phishing", "spear phishing",
    "vishing", "smishing", "social engineering", "business email compromise", "bec",
    "supply chain attack", "supply chain comprom",
    "ddos", "denial of service", "intrusion", "network intrusion",
    # Extortion / dark web / criminal infrastructure
    "extortion", "double extortion", "leak site", "ransom demand",
    "darknet", "dark web", "tor network", "stolen credentials",
    "cryptocurrency fraud", "crypto scam", "money mule",
    # Defensive & operational security
    "cybersecurity", "cyber security", "information security", "infosec",
    "threat intelligence", "incident response", "forensic", "malware analysis",
    "red team", "blue team", "pentest", "penetration test",
    "security researcher", "security advisory", "soc analyst",
    "indicator of compromise", "ioc", "ttp", "mitre att&ck",
    "sigma rule", "yara rule", "siem", "edr", "xdr", "ids", "ips",
    "zero trust", "patch management", "vulnerability management",
    "firewall rule", "intrusion detection",
    # OT / ICS / critical infrastructure
    "scada", "ics attack", "ot network", "operational technology",
    "industrial control", "plc", "hmi", "modbus",
    # Standards / agencies in security context
    "cisa alert", "cisa advisory", "nist framework", "mitre",
    "firmware vulnerability", "firmware update",
    # Authentication & identity attacks
    "mfa bypass", "2fa bypass", "session hijack", "token theft",
    "oauth abuse", "saml attack", "kerberoast", "pass-the-hash",
]

# Pre-compiled as a single alternation for speed on long article texts.
_GATE_RE: re.Pattern = re.compile(
    "|".join(re.escape(t) for t in _CYBER_TERMS),
    re.IGNORECASE,
)


def is_cyber_relevant(
    text: str | None,
    source_domain: str | None = None,
) -> bool:
    """Return True if the article is cyber-relevant or the source is exempt.

    Called after full-text extraction in Phase 4. A False return means the
    article should be filtered with reason 'no cyber relevance'.
    """
    if source_domain:
        domain = source_domain.lower().removeprefix("www.")
        if domain in EXEMPT_DOMAINS:
            return True

    if not text:
        # No text extracted — let the existing min-length filter handle it.
        return True

    return bool(_GATE_RE.search(text))
