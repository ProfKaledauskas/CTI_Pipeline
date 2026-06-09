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
    "theregister.com",
})

_CYBER_TERMS: list[str] = [
    # Attack types & malware families
    "ransomware", "malware", "spyware", "trojan", "rootkit", "botnet",
    "keylogger", "infostealer", "stealer", "dropper", "loader", "backdoor",
    "worm", "exploit", "exploited", "exploitation", "payload", "shellcode",
    "obfuscat", "evasion", "sandbox",
    "stager", "implant", "beacon", "c2 implant", "post-exploitation",
    "living off the land", "lolbins", "lolbin",
    # Hacking / intrusion
    "hack", "hacker", "hacking", "hacked", "intrusion",
    "breach", "breached", "compromised", "unauthorized access",
    "network intrusion", "cyber intrusion",
    # Threat actor / campaign
    "threat actor", "threat group", "apt ", "nation-state", "nation state",
    "espionage", "cyber espionage", "hacktivist", "ransomware group",
    "access broker", "initial access", "lateral movement", "persistence",
    "command and control", "c2 server", "c&c", "cobalt strike",
    "state-sponsored", "state sponsored", "advanced persistent threat",
    # Incident & vulnerability
    "vulnerability", "zero-day", "zero day", "cve-", "patch tuesday",
    "security advisory", "bug bounty", "vulnerability disclosure",
    "privilege escalation", "remote code execution", "rce",
    "sql injection", "cross-site scripting", "xss", "ssrf", "path traversal",
    "buffer overflow", "use-after-free", "arbitrary code", "memory corruption",
    "type confusion", "heap spray", "integer overflow",
    "data breach", "data leak", "data exfiltrat", "data theft",
    "credential", "password spray", "brute force", "phishing", "spear phishing",
    "vishing", "smishing", "social engineering", "business email compromise", "bec",
    "supply chain attack", "supply chain comprom", "software supply chain",
    "ddos", "denial of service", "dos attack",
    # Extortion / criminal infrastructure
    "extortion", "double extortion", "leak site", "ransom demand",
    "darknet", "dark web", "tor network", "stolen credentials",
    "cryptocurrency fraud", "crypto scam", "money mule", "initial coin offering fraud",
    "sim swap", "sim swapping",
    # Defensive / operational security
    "cybersecurity", "cyber security", "information security", "infosec",
    "threat intelligence", "incident response", "forensic", "malware analysis",
    "red team", "blue team", "pentest", "penetration test",
    "security researcher", "soc analyst",
    "indicator of compromise", "ioc", "ttp", "mitre att&ck",
    "sigma rule", "yara rule", "siem", "edr", "xdr", "ids", "ips",
    "zero trust", "patch management", "vulnerability management",
    "firewall", "intrusion detection", "security patch", "security update",
    "threat hunting", "digital forensics", "dfir",
    # OT / ICS / critical infrastructure
    "scada", "ics attack", "ot network", "operational technology",
    "industrial control", "plc", "hmi", "modbus",
    # Agencies / standards in security context
    "cisa alert", "cisa advisory", "nist framework", "mitre",
    "firmware vulnerability", "firmware update",
    # Authentication & identity attacks
    "mfa bypass", "2fa bypass", "session hijack", "token theft",
    "oauth abuse", "saml attack", "kerberoast", "pass-the-hash",
    "credential stuffing", "account takeover", "ato ",
    # Geopolitical / state-nexus operations (catches news articles that don't use cyber jargon)
    "cyberattack", "cyber attack", "cyber warfare", "cyber war",
    "cyber operation", "offensive cyber", "information warfare",
    "disinformation campaign", "influence operation",
    "election interference", "election security",
    "critical infrastructure attack",
    "sanctions", "indictment", "charged with hacking",
    "attributed to", "attribution",
    # Surveillance / spyware
    "pegasus spyware", "predator spyware", "commercial spyware",
    "stalkerware", "surveillance software", "lawful intercept",
    # Cloud / SaaS specific
    "cloud breach", "misconfigured", "exposed bucket", "s3 bucket",
    "exposed database", "open port", "open redirect",
    "api key leak", "secret leak", "hardcoded credential",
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
    """Return True if the article is cyber-relevant or the source is exempt."""
    if source_domain:
        domain = source_domain.lower().removeprefix("www.")
        if domain in EXEMPT_DOMAINS:
            return True

    if not text:
        return True

    return bool(_GATE_RE.search(text))
