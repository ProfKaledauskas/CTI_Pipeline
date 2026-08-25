"""Topic classification — the relevance boundary for the aggregation platform.

Replaces the old binary cyber-relevance gate: instead of "is this cyber, keep
or drop", every article is classified into intelligence topics. An article that
matches at least one topic is kept and labeled; one that matches no topic is
dropped as "no intel relevance". The classifier *is* the gate.

Topics (extend freely — add a term list + register it in ``TOPIC_MATCHERS``):
  cyber       - cyberattacks, malware, breaches, vulnerabilities, threat actors
  political   - elections, diplomacy, sanctions, government, geopolitics
  terrorism   - terrorism, extremism, radicalization, designated groups
  military    - armed conflict + espionage / intelligence operations

Keyword lists favor multi-word / anchored terms to keep substring matching from
firing on unrelated words (e.g. "war" hits "software", so we use "warfare").
The cyber list is reused from ``cyber_gate`` so it stays authoritative in one
place.
"""

import re

from .cyber_gate import _GATE_RE as _CYBER_RE
from .cyber_gate import EXEMPT_DOMAINS

# Canonical topic keys, in display order. UI maps these to labels/colors.
TOPIC_KEYS: tuple[str, ...] = ("cyber", "political", "terrorism", "military")

_POLITICAL_TERMS: list[str] = [
    "election", "electoral", "referendum", "parliament", "congress",
    "senate", "prime minister", "president", "presidential", "government",
    "ministry", "foreign minister", "diplomat", "diplomatic", "diplomacy",
    "embassy", "ambassador", "sanction", "sanctions", "treaty", "summit",
    "geopolitic", "foreign policy", "state department", "united nations",
    "nato", "european union", "legislation", "voters", "ballot",
    "regime", "authoritarian", "protest", "unrest", "political crisis",
    "cabinet", "impeach", "bilateral", "trade war", "tariff", "tariffs",
    "annexation", "sovereignty", "border dispute", "peace talks",
    "human rights", "dissident", "opposition leader", "coup d'etat",
    "military coup", "propaganda", "disinformation", "influence operation",
    "election interference", "foreign interference",
]

_TERRORISM_TERMS: list[str] = [
    "terroris", "terror attack", "extremis", "jihad", "islamic state",
    "isil", "daesh", "al-qaeda", "al qaeda", "al-shabaab", "boko haram",
    "taliban", "hezbollah", " hamas ", "radicaliz", "radicalis",
    "suicide bomb", "car bomb", "improvised explosive", "mass shooting",
    "hostage", "insurgen", "militant", "lone wolf", "domestic terror",
    "white supremac", "neo-nazi", "violent extremis", "caliphate",
    "designated terrorist",
]

_MILITARY_TERMS: list[str] = [
    # Armed conflict
    "military", "armed forces", "air force", "troops", "soldier",
    "warfare", "war crime", "airstrike", "air strike", "missile",
    "drone strike", "artillery", "invasion", "frontline", "front line",
    "ceasefire", "armistice", "combat", "battalion", "brigade",
    "paramilitary", "warship", "fighter jet", "nuclear weapon",
    "ballistic missile", "defense ministry", "defence ministry",
    "pentagon", "arms shipment", "weapons transfer", "mobilization",
    "conscription", "occupied territory", "shelling", "bombardment",
    # Espionage / intelligence
    "espionage", "spy agency", "spies", "spying", "intelligence agency",
    "counterintelligence", "counter-intelligence", "surveillance",
    "covert operation", "clandestine", "double agent", "defector",
    "classified document", "state secret", "wiretap", "eavesdropping",
    "informant", "reconnaissance", "sabotage", "assassination", "mossad",
    "fsb", "mi6", "national security agency", "foreign intelligence",
]


def _compile(terms: list[str]) -> re.Pattern:
    return re.compile("|".join(re.escape(t) for t in terms), re.IGNORECASE)


# Topic -> compiled matcher. Cyber reuses the vetted gate regex.
TOPIC_MATCHERS: dict[str, re.Pattern] = {
    "cyber": _CYBER_RE,
    "political": _compile(_POLITICAL_TERMS),
    "terrorism": _compile(_TERRORISM_TERMS),
    "military": _compile(_MILITARY_TERMS),
}


def classify_topics(
    text: str | None,
    source_domain: str | None = None,
) -> list[str]:
    """Return the intelligence topics an article belongs to (in TOPIC_KEYS
    order). Empty list means no topic matched -> not intel-relevant.

    Specialist cyber publishers (``EXEMPT_DOMAINS``) always get the ``cyber``
    label even if the keyword scan misses, preserving the old exemption for
    niche technical write-ups.
    """
    topics: list[str] = []
    if text:
        for key in TOPIC_KEYS:
            if TOPIC_MATCHERS[key].search(text):
                topics.append(key)

    if source_domain:
        domain = source_domain.lower().removeprefix("www.")
        if domain in EXEMPT_DOMAINS and "cyber" not in topics:
            topics.insert(0, "cyber")

    return topics


def is_intel_relevant(
    text: str | None,
    source_domain: str | None = None,
) -> bool:
    """True if the article matches at least one intelligence topic (or the
    source is an exempt specialist publisher). The relevance gate."""
    return bool(classify_topics(text, source_domain))
