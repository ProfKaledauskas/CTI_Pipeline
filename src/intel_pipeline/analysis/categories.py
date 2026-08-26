import logging
import re
from pathlib import Path

from ..config import (
    AMBIGUOUS_ALIASES_FILE,
    AMBIGUOUS_SECTOR_KEYWORDS_FILE,
    MIN_ALIAS_LENGTH,
    MITRE_BUNDLE_MAX_AGE_DAYS,
    MITRE_BUNDLE_PATH,
    MITRE_BUNDLE_URL,
)
from ..utils import load_nonempty_lines
from .mitre_loader import build_apt_groups

logger = logging.getLogger(__name__)

# ── Sectors ──────────────────────────────────────────────────────────────────

SECTOR_KEYWORDS: dict[str, list[str]] = {
    # CISA Critical Infrastructure Sector 1
    "Chemical": [
        "chemical",
        "chemical plant",
        "chemical facility",
        "petrochemical",
        "toxic chemical",
        "hazmat",
        "hazardous material",
        "chemical manufacturer",
        "chlorine",
        "ammonia plant",
        "industrial chemical",
        "chemical sector",
        "specialty chemical",
        "agrochemical",
    ],
    # CISA Critical Infrastructure Sector 2
    "Commercial Facilities": [
        "commercial facility",
        "retail",
        "shopping mall",
        "hotel",
        "casino",
        "stadium",
        "sports venue",
        "arena",
        "theme park",
        "convention center",
        "office building",
        "real estate",
        "hospitality",
        "entertainment venue",
        "commercial real estate",
        "lodging",
    ],
    # CISA Critical Infrastructure Sector 3
    "Communications": [
        "telecom",
        "telecommunications",
        "mobile network",
        "5g",
        "carrier",
        "isp",
        "internet provider",
        "broadband",
        "wireless",
        "att",
        "verizon",
        "t-mobile",
        "vodafone",
        "telefonica",
        "cell tower",
        "satellite",
        "satellite communications",
        "communications network",
        "internet infrastructure",
        "dns",
        "undersea cable",
        "submarine cable",
        "communication sector",
    ],
    # CISA Critical Infrastructure Sector 4
    "Critical Manufacturing": [
        "critical manufacturing",
        "steel mill",
        "iron ore",
        "iron and steel",
        "aluminum",
        "primary metal",
        "machinery manufacturer",
        "heavy equipment",
        "engine manufacturer",
        "turbine",
        "aerospace manufacturer",
        "automotive manufacturer",
        "vehicle manufacturer",
        "manufacturing plant",
        "industrial manufacturer",
        "assembly plant",
    ],
    # CISA Critical Infrastructure Sector 5
    "Dams": [
        "dam",
        "hydroelectric",
        "reservoir",
        "levee",
        "flood control",
        "water control structure",
        "hydropower",
        "irrigation dam",
        "dam infrastructure",
        "dam sector",
    ],
    # CISA Critical Infrastructure Sector 6
    "Defense Industrial Base": [
        "defense contractor",
        "defense industrial base",
        "dib",
        "lockheed",
        "raytheon",
        "northrop",
        "bae systems",
        "general dynamics",
        "boeing defense",
        "weapons manufacturer",
        "missile manufacturer",
        "drone manufacturer",
        "military contractor",
        "pentagon",
        "defense industry",
        "arms manufacturer",
        "defense supplier",
        "military hardware",
    ],
    # CISA Critical Infrastructure Sector 7
    "Emergency Services": [
        "emergency services",
        "first responder",
        "fire department",
        "fire service",
        "police",
        "police department",
        "law enforcement",
        "ems",
        "emergency medical",
        "ambulance",
        "911",
        "public safety",
        "rescue",
        "emergency management",
        "fema",
        "coast guard",
        "search and rescue",
    ],
    # CISA Critical Infrastructure Sector 8
    "Energy": [
        "energy sector",
        "oil",
        "gas",
        "petroleum",
        "oil pipeline",
        "gas pipeline",
        "power grid",
        "electricity",
        "electric utility",
        "utility",
        "nuclear power",
        "renewable energy",
        "solar",
        "wind farm",
        "refinery",
        "opec",
        "lng",
        "coal",
        "power plant",
        "electrical grid",
        "scada",
        "natural gas",
        "oil and gas",
        "offshore drilling",
        "electric grid",
        "energy infrastructure",
    ],
    # CISA Critical Infrastructure Sector 9
    "Financial Services": [
        "bank",
        "banking",
        "financial services",
        "finance",
        "fintech",
        "stock exchange",
        "nasdaq",
        "nyse",
        "swift",
        "payment system",
        "cryptocurrency",
        "bitcoin",
        "blockchain",
        "atm",
        "credit card",
        "wire transfer",
        "investment firm",
        "hedge fund",
        "insurance",
        "central bank",
        "federal reserve",
        "treasury",
        "brokerage",
        "trading platform",
        "forex",
        "financial institution",
        "credit union",
        "money transfer",
    ],
    # CISA Critical Infrastructure Sector 10
    "Food and Agriculture": [
        "food",
        "agriculture",
        "farming",
        "crop",
        "livestock",
        "food supply",
        "food processing",
        "grocery",
        "supermarket",
        "food manufacturer",
        "food safety",
        "fda food",
        "usda",
        "water irrigation",
        "agribusiness",
        "food and agriculture",
        "food sector",
        "meat processing",
        "dairy",
        "grain",
        "supply chain food",
    ],
    # CISA Critical Infrastructure Sector 11
    "Government Facilities": [
        "government",
        "ministry",
        "parliament",
        "senate",
        "congress",
        "federal agency",
        "government building",
        "government facility",
        "state agency",
        "municipality",
        "city hall",
        "courthouse",
        "military base",
        "embassy",
        "consulate",
        "diplomatic",
        "homeland security",
        "election infrastructure",
        "voting system",
        "government network",
        "federal government",
        "local government",
    ],
    # CISA Critical Infrastructure Sector 12
    "Healthcare and Public Health": [
        "hospital",
        "healthcare",
        "health system",
        "clinic",
        "pharmacy",
        "pharmaceutical",
        "biotech",
        "drug maker",
        "patient data",
        "health record",
        "ehr",
        "electronic health record",
        "fda",
        "nhs",
        "vaccine",
        "medical device",
        "health insurance",
        "medicare",
        "medicaid",
        "public health",
        "health sector",
        "medical center",
        "health department",
        "cdc",
        "world health organization",
        "who pandemic",
        "who alert",
        "laboratory",
        "blood bank",
    ],
    # CISA Critical Infrastructure Sector 13
    "Information Technology": [
        "software",
        "hardware",
        "cloud computing",
        "saas",
        "microsoft",
        "google",
        "amazon web services",
        "aws",
        "apple",
        "meta",
        "oracle",
        "ibm",
        "cisco",
        "vmware",
        "salesforce",
        "semiconductor",
        "chip maker",
        "processor",
        "data center",
        "tech company",
        "it company",
        "cybersecurity company",
        "open source software",
        "github",
        "zero-day",
        "software vulnerability",
        "patch",
        "firmware",
        "it sector",
        "information technology",
        "managed service provider",
        "msp",
        "cloud provider",
        "software supply chain",
    ],
    # CISA Critical Infrastructure Sector 14
    "Nuclear Reactors, Materials, and Waste": [
        "nuclear reactor",
        "nuclear plant",
        "nuclear facility",
        "nuclear material",
        "radioactive",
        "nuclear waste",
        "spent fuel",
        "uranium",
        "plutonium",
        "iaea",
        "nuclear regulatory",
        "nrc",
        "nuclear sector",
        "radiological",
        "nuclear energy",
    ],
    # CISA Critical Infrastructure Sector 15
    "Transportation Systems": [
        "transportation",
        "aviation",
        "airline",
        "airport",
        "railway",
        "railroad",
        "freight",
        "seaport",
        "maritime port",
        "maritime",
        "shipping",
        "logistics",
        "cargo",
        "trucking",
        "pipeline transportation",
        "mass transit",
        "subway",
        "public transit",
        "faa",
        "tsa",
        "transportation infrastructure",
        "traffic system",
    ],
    # CISA Critical Infrastructure Sector 16
    "Water and Wastewater Systems": [
        "water utility",
        "water system",
        "wastewater",
        "water treatment",
        "drinking water",
        "water infrastructure",
        "water supply",
        "water plant",
        "sewage",
        "water sector",
        "water authority",
        "epa water",
        "water and wastewater",
        "desalination",
        "water scada",
        "water ics",
    ],
}

# ── Countries ────────────────────────────────────────────────────────────────
# Format: display name → match terms (name, adjective, demonym, aliases)

COUNTRY_TERMS: dict[str, list[str]] = {
    "Russia": [
        "russia",
        "russian",
        "kremlin",
        "moscow",
        "fsb",
        "gru",
        "svr",
        "cozy bear",
        "fancy bear",
    ],
    "China": [
        "china",
        "chinese",
        "beijing",
        "prc",
        "people's republic of china",
        "pla",
        "mss",
    ],
    "North Korea": [
        "north korea",
        "north korean",
        "dprk",
        "pyongyang",
        "lazarus",
    ],
    "Iran": ["iran", "iranian", "tehran", "irgc", "islamic republic"],
    "United States": [
        "united states",
        "u.s.",
        "us government",
        "american",
        "washington d.c.",
    ],
    "Ukraine": ["ukraine", "ukrainian", "kyiv", "kiev"],
    "Israel": ["israel", "israeli", "tel aviv", "mossad", "unit 8200"],
    "United Kingdom": [
        "united kingdom",
        "uk",
        "britain",
        "british",
        "gchq",
        "london",
    ],
    "Germany": ["germany", "german", "berlin", "bsi"],
    "France": ["france", "french", "paris", "anssi"],
    "India": ["india", "indian", "new delhi", "cert-in"],
    "Pakistan": ["pakistan", "pakistani", "islamabad"],
    "Turkey": ["turkey", "turkish", "ankara", "türkiye"],
    "Saudi Arabia": ["saudi arabia", "saudi", "riyadh"],
    "United Arab Emirates": [
        "united arab emirates",
        "uae",
        "abu dhabi",
        "dubai",
    ],
    "Brazil": ["brazil", "brazilian", "brasília"],
    "Australia": ["australia", "australian", "canberra", "acsc"],
    "Canada": ["canada", "canadian", "ottawa", "cse", "cccs"],
    "Japan": ["japan", "japanese", "tokyo", "nisc"],
    "South Korea": [
        "south korea",
        "south korean",
        "republic of korea",
        "seoul",
        "kisa",
    ],
    "Taiwan": ["taiwan", "taiwanese", "taipei"],
    "Vietnam": ["vietnam", "vietnamese", "hanoi"],
    "Indonesia": ["indonesia", "indonesian", "jakarta"],
    "Philippines": ["philippines", "philippine", "manila"],
    "Bangladesh": ["bangladesh", "bangladeshi", "dhaka"],
    "Poland": ["poland", "polish", "warsaw"],
    "Netherlands": ["netherlands", "dutch", "amsterdam", "the hague"],
    "Belgium": ["belgium", "belgian", "brussels"],
    "Switzerland": ["switzerland", "swiss", "bern"],
    "Sweden": ["sweden", "swedish", "stockholm"],
    "Finland": ["finland", "finnish", "helsinki"],
    "Norway": ["norway", "norwegian", "oslo"],
    "Denmark": ["denmark", "danish", "copenhagen"],
    "Spain": ["spain", "spanish", "madrid"],
    "Italy": ["italy", "italian", "rome"],
    "Romania": ["romania", "romanian", "bucharest"],
    "Czech Republic": ["czech republic", "czech", "czechia", "prague"],
    "Hungary": ["hungary", "hungarian", "budapest"],
    "Georgia": ["georgia", "georgian", "tbilisi"],
    "Azerbaijan": ["azerbaijan", "azerbaijani", "baku"],
    "Kazakhstan": ["kazakhstan", "kazakhstani", "nur-sultan", "astana"],
    "Singapore": ["singapore", "singaporean"],
    "Malaysia": ["malaysia", "malaysian", "kuala lumpur"],
    "Thailand": ["thailand", "thai", "bangkok"],
    "Mexico": ["mexico", "mexican", "mexico city"],
    "Colombia": ["colombia", "colombian", "bogota"],
    "Argentina": ["argentina", "argentine", "buenos aires"],
    "Nigeria": ["nigeria", "nigerian", "abuja", "lagos"],
    "South Africa": [
        "south africa",
        "south african",
        "johannesburg",
        "pretoria",
    ],
    "Egypt": ["egypt", "egyptian", "cairo"],
    "Morocco": ["morocco", "moroccan", "rabat"],
    "Ethiopia": ["ethiopia", "ethiopian", "addis ababa"],
    "Kenya": ["kenya", "kenyan", "nairobi"],
    "Iraq": ["iraq", "iraqi", "baghdad"],
    "Syria": ["syria", "syrian", "damascus"],
    "Lebanon": ["lebanon", "lebanese", "beirut", "hezbollah"],
    "Afghanistan": ["afghanistan", "afghan", "kabul", "taliban"],
    "Belarus": ["belarus", "belarusian", "minsk"],
    "Serbia": ["serbia", "serbian", "belgrade"],
    "Bulgaria": ["bulgaria", "bulgarian", "sofia"],
    "Greece": ["greece", "greek", "athens"],
    "Portugal": ["portugal", "portuguese", "lisbon"],
    "Austria": ["austria", "austrian", "vienna"],
    "New Zealand": ["new zealand", "new zealander", "wellington"],
}

# ── APT / Hacktivist Groups ──────────────────────────────────────────────────
# Loaded from the MITRE ATT&CK STIX bundle at startup.
# The hardcoded dict below is the fallback when the bundle is unavailable.

_APT_GROUPS_FALLBACK: dict[str, list[str]] = {
    # Russia-nexus
    "APT28": [
        "apt28",
        "fancy bear",
        "sofacy",
        "pawn storm",
        "strontium",
        "tsar team",
        "sednit",
    ],
    "APT29": [
        "apt29",
        "cozy bear",
        "the dukes",
        "nobelium",
        "midnight blizzard",
        "yttrium",
        "cozy duke",
    ],
    "Sandworm": [
        "sandworm",
        "voodoo bear",
        "iridium",
        "seashell blizzard",
        "telebots",
        "electrum",
    ],
    "Turla": [
        "turla",
        "snake",
        "uroburos",
        "venomous bear",
        "secret blizzard",
        "waterbug",
        "krypton",
    ],
    "Gamaredon": [
        "gamaredon",
        "primitive bear",
        "armageddon",
        "shuckworm",
        "actinium",
    ],
    "Callisto": [
        "callisto",
        "seaborgium",
        "star blizzard",
        "coldriver",
        "dancing salome",
    ],
    "INDRIK SPIDER": ["indrik spider", "evil corp", "dridex gang"],
    "CARBON SPIDER": ["carbon spider", "fin7", "carbanak"],
    # China-nexus
    "APT1": [
        "apt1",
        "comment crew",
        "comment panda",
        "unit 61398",
        "shady rat",
    ],
    "APT10": ["apt10", "stone panda", "menupass", "cloud hopper", "potassium"],
    "APT3": ["apt3", "gothic panda", "unc0251", "buckeye", "tin baron"],
    "APT40": [
        "apt40",
        "bronze mohawk",
        "temp.periscope",
        "leviathan",
        "gadolinium",
        "kryptonite panda",
    ],
    "APT41": [
        "apt41",
        "winnti",
        "double dragon",
        "barium",
        "earth baku",
        "wicked panda",
    ],
    "Volt Typhoon": [
        "volt typhoon",
        "bronze silhouette",
        "vanguard panda",
        "dev-0391",
    ],
    "Salt Typhoon": [
        "salt typhoon",
        "ghost emperor",
        "famed sparrow",
        "earth estries",
    ],
    "Mustang Panda": [
        "mustang panda",
        "bronze president",
        "earth preta",
        "temp.hex",
        "lucky mouse",
    ],
    "APT15": ["apt15", "ke3chang", "vixen panda", "nickel", "mirage"],
    "APT31": ["apt31", "zirconium", "judgment panda", "hurricane panda"],
    "Hafnium": ["hafnium"],
    # North Korea-nexus
    "Lazarus Group": [
        "lazarus group",
        "lazarus",
        "hidden cobra",
        "zinc",
        "diamond sleet",
        "guardians of peace",
        "whois team",
    ],
    "Kimsuky": [
        "kimsuky",
        "thallium",
        "emerald sleet",
        "velvet chollima",
        "black banshee",
    ],
    "Bluenoroff": ["bluenoroff", "stardust chollima", "copernicium"],
    "Andariel": ["andariel", "onyx sleet", "silent chollima", "plutonium"],
    "APT37": [
        "apt37",
        "reaper",
        "group123",
        "starcraft",
        "scarecrow",
        "ricochet chollima",
    ],
    "APT38": ["apt38", "nickel gladstone"],
    # Iran-nexus
    "APT33": [
        "apt33",
        "refined kitten",
        "holmium",
        "elfin",
        "peach sandstorm",
    ],
    "APT34": ["apt34", "oilrig", "helix kitten", "crambus", "hazel sandstorm"],
    "APT35": [
        "apt35",
        "charming kitten",
        "phosphorus",
        "mint sandstorm",
        "ta453",
        "newscaster",
    ],
    "APT39": ["apt39", "chafer", "remix kitten", "cotton sandstorm"],
    "MuddyWater": [
        "muddywater",
        "mercury",
        "static kitten",
        "mango sandstorm",
        "seedworm",
    ],
    "Agrius": [
        "agrius",
        "pink sandstorm",
        "americium",
        "deadwood",
        "blackshadow",
    ],
    # Pakistan-nexus
    "APT36": [
        "apt36",
        "transparent tribe",
        "projectm",
        "mythic leopard",
        "operation c-major",
    ],
    # Vietnam-nexus
    "APT32": ["apt32", "ocean lotus", "canvas cyclone", "cobalt kitty"],
    # India-nexus
    "SideWinder": [
        "sidewinder",
        "rattlesnake",
        "razor tiger",
        "apt-c-17",
        "t-apt-04",
    ],
    # Multi/Unknown nexus
    "FIN7": ["fin7", "carbanak group", "navigator group"],
    "FIN8": ["fin8", "syssphinx"],
    "Scattered Spider": [
        "scattered spider",
        "unc3944",
        "octo tempest",
        "starfraud",
        "muddledlibra",
    ],
    "Lapsus$": ["lapsus$", "lapsus", "dev-0537", "strawberry tempest"],
    "REvil": ["revil", "sodinokibi", "gold southfield"],
    "Conti": ["conti group", "conti ransomware", "wizard spider"],
    "LockBit": ["lockbit", "lockbit 2.0", "lockbit 3.0", "lockbit black"],
    "BlackCat": ["blackcat", "alphv", "noberus"],
    "Cl0p": ["cl0p", "clop", "ta505", "fin11"],
    "BlackMatter": ["blackmatter", "darkside"],
    "Hive": ["hive ransomware", "hive group"],
    "Play": ["play ransomware", "playcrypt"],
    "Akira": ["akira ransomware"],
    "Rhysida": ["rhysida"],
    "8Base": ["8base"],
    "Medusa": ["medusa ransomware", "medusalocker"],
    "BianLian": ["bianlian"],
    "Royal": ["royal ransomware"],
    "Vice Society": ["vice society"],
    "Qilin": ["qilin ransomware", "agenda ransomware"],
    # Hacktivists
    "Anonymous": ["anonymous", "anon collective"],
    "KillNet": ["killnet", "kill net"],
    "NoName057(16)": ["noname057", "no name 057"],
    "IT Army of Ukraine": ["it army of ukraine", "ukrainian it army"],
    "Cyber Av3ngers": ["cyber av3ngers", "cyberav3ngers"],
    "SiegedSec": ["siegedsec"],
    "GhostSec": ["ghostsec", "ghost security"],
    "Predatory Sparrow": ["predatory sparrow", "gonjeshke darande"],
}


def _load_apt_groups() -> dict[str, list[str]]:
    """
    Try to load group aliases from the ATT&CK bundle.

    Merges ATT&CK data with the fallback dict so hacktivist groups and
    non-ATT&CK entries are always present. ATT&CK data wins on conflict
    (richer alias lists).
    """
    mitre_groups = build_apt_groups(
        MITRE_BUNDLE_PATH, MITRE_BUNDLE_URL, MITRE_BUNDLE_MAX_AGE_DAYS
    )
    if not mitre_groups:
        logger.warning(
            "Using hardcoded APT group list (MITRE bundle unavailable)"
        )
        return _APT_GROUPS_FALLBACK

    merged = dict(_APT_GROUPS_FALLBACK)
    merged.update(mitre_groups)
    logger.info(
        "APT groups: %d from ATT&CK + fallback merged (%d total)",
        len(mitre_groups),
        len(merged),
    )
    return merged


APT_GROUPS: dict[str, list[str]] = _load_apt_groups()


_ALIAS_OVERLAP_THRESHOLD = 2


def _build_canonical_map(groups: dict[str, list[str]]) -> dict[str, str]:
    """Collapse duplicate group entries into one canonical name.

    The fallback dict and the ATT&CK bundle sometimes carry the same actor
    under two names ("Sandworm" vs "Sandworm Team"). They rarely list each
    other's name, but they share distinctive aliases (electrum, iridium), so
    two entries sharing >= _ALIAS_OVERLAP_THRESHOLD aliases are treated as the
    same actor and the sparser one collapses into the richer.
    """
    from collections import defaultdict

    alias_sets = {g: {a.lower() for a in al} for g, al in groups.items()}
    alias_index: dict[str, set[str]] = defaultdict(set)
    for group, aliases in alias_sets.items():
        for alias in aliases:
            alias_index[alias].add(group)

    canonical: dict[str, str] = {}
    # Richest entries first, so they win as the canonical name.
    by_richness = sorted(
        groups, key=lambda g: len(alias_sets[g]), reverse=True
    )
    for group in by_richness:
        if group in canonical:
            continue
        shared: dict[str, int] = defaultdict(int)
        for alias in alias_sets[group]:
            for other in alias_index[alias]:
                if other != group:
                    shared[other] += 1
        for other, count in shared.items():
            if (
                other not in canonical
                and count >= _ALIAS_OVERLAP_THRESHOLD
                and len(alias_sets[other]) <= len(alias_sets[group])
            ):
                canonical[other] = group

    def resolve(name: str) -> str:
        seen: set[str] = set()
        while name in canonical and name not in seen:
            seen.add(name)
            name = canonical[name]
        return name

    return {name: resolve(name) for name in canonical}


_GROUP_CANONICAL: dict[str, str] = _build_canonical_map(APT_GROUPS)

# ── Matching engine ──────────────────────────────────────────────────────────


def _build_pattern(terms: list[str]) -> re.Pattern:
    sorted_terms = sorted(terms, key=len, reverse=True)
    escaped = [re.escape(t) for t in sorted_terms]
    return re.compile(
        r"(?<!\w)(?:" + "|".join(escaped) + r")(?!\w)", re.IGNORECASE
    )


def _load_ambiguous_sector_keywords() -> frozenset[str]:
    path = Path(AMBIGUOUS_SECTOR_KEYWORDS_FILE)
    if not path.exists():
        return frozenset()
    return frozenset(t.strip().lower() for t in load_nonempty_lines(path))


_AMBIGUOUS_SECTOR_KEYWORDS = _load_ambiguous_sector_keywords()


def _match_sector_terms(sector: str, keywords: list[str]) -> list[str]:
    """Drop bare common-word keywords (gas, oil, police, ...) from a sector's
    match list to cut false positives. Never empties a sector: if every term
    were ambiguous, the original list is kept."""
    kept = [
        kw for kw in keywords
        if kw.lower() not in _AMBIGUOUS_SECTOR_KEYWORDS
    ]
    return kept or keywords


_SECTOR_PATTERNS: dict[str, re.Pattern] = {
    sector: _build_pattern(_match_sector_terms(sector, kws))
    for sector, kws in SECTOR_KEYWORDS.items()
}

_COUNTRY_PATTERNS: dict[str, re.Pattern] = {
    country: _build_pattern(terms) for country, terms in COUNTRY_TERMS.items()
}


def _load_ambiguous_aliases() -> frozenset[str]:
    path = Path(AMBIGUOUS_ALIASES_FILE)
    if not path.exists():
        return frozenset()
    return frozenset(t.strip().lower() for t in load_nonempty_lines(path))


_AMBIGUOUS_ALIASES = _load_ambiguous_aliases()


def _match_terms(group: str, aliases: list[str]) -> list[str]:
    """Aliases to actually match on: drop ambiguous common-words and very
    short tokens, but always keep the canonical group name so it still hits."""
    kept = [
        alias
        for alias in aliases
        if alias.lower() not in _AMBIGUOUS_ALIASES
        and len(alias.strip()) >= MIN_ALIAS_LENGTH
    ]
    if group not in kept:
        kept.append(group)
    return kept


_GROUP_PATTERNS: dict[str, re.Pattern] = {
    group: _build_pattern(_match_terms(group, aliases))
    for group, aliases in APT_GROUPS.items()
}


def extract_categories(
    title: str | None,
    summary: str | None,
    text: str | None,
) -> dict:
    # Title + summary weighted higher: duplicated to match more readily
    corpus = " ".join(filter(None, [title, summary, title, summary, text]))

    countries: list[str] = []
    for country, pat in _COUNTRY_PATTERNS.items():
        if pat.search(corpus):
            countries.append(country)

    sectors: list[str] = []
    for sector, pat in _SECTOR_PATTERNS.items():
        if pat.search(corpus):
            sectors.append(sector)

    groups: set[str] = set()
    for group, pat in _GROUP_PATTERNS.items():
        if pat.search(corpus):
            groups.add(_GROUP_CANONICAL.get(group, group))

    return {
        "countries": sorted(countries),
        "sectors": sorted(sectors),
        "groups": sorted(groups),
    }


def extract_groups(
    title: str | None,
    summary: str | None,
    text: str | None,
) -> list[str]:
    """Just the MITRE-matched actor/APT groups (canonicalized).

    Used on the AI-disabled path. The AI path instead lets the model name the
    actors actually discussed (avoiding keyword false positives like 'Play'
    matching 'Google Play') and canonicalizes them via
    :func:`canonicalize_actors`.
    """
    corpus = " ".join(filter(None, [title, summary, title, summary, text]))
    groups: set[str] = set()
    for group, pat in _GROUP_PATTERNS.items():
        if pat.search(corpus):
            groups.add(_GROUP_CANONICAL.get(group, group))
    return sorted(groups)


def _build_actor_alias_index() -> dict[str, str]:
    """Lowercased actor name/alias -> canonical MITRE group name."""
    idx: dict[str, str] = {}
    for group, aliases in APT_GROUPS.items():
        canon = _GROUP_CANONICAL.get(group, group)
        for name in (group, *aliases):
            key = name.lower().strip()
            if key:
                idx.setdefault(key, canon)
    return idx


_ACTOR_ALIAS_INDEX: dict[str, str] = _build_actor_alias_index()


def canonicalize_actors(names: list[str]) -> list[str]:
    """Map AI-named actors onto canonical MITRE names for STIX-stable ids.

    A name matching a known alias resolves to the canonical group (e.g.
    'Midnight Blizzard' -> 'APT29'); an unknown actor is kept as written so
    genuinely new crews aren't dropped."""
    out: list[str] = []
    for name in names:
        if not name or not name.strip():
            continue
        canon = _ACTOR_ALIAS_INDEX.get(name.lower().strip(), name.strip())
        if canon not in out:
            out.append(canon)
    return sorted(out)


_SNIPPET_CONTEXT = 90  # chars on each side of the match


_HTML_TAG = re.compile(r"<[^>]+>|&[a-zA-Z0-9#]+;")


def _get_snippet(corpus: str, pat: re.Pattern) -> tuple[str, str] | None:
    """Return (snippet_text, matched_word) or None."""
    clean = _HTML_TAG.sub(" ", corpus)
    clean = re.sub(r"\s+", " ", clean)
    m = pat.search(clean)
    if not m:
        return None
    matched_word = clean[m.start() : m.end()]
    raw_start = max(0, m.start() - _SNIPPET_CONTEXT)
    raw_end = min(len(clean), m.end() + _SNIPPET_CONTEXT)

    # Snap start forward to the next word boundary (skip partial word)
    if raw_start > 0:
        ws = re.search(r"\s", clean[raw_start : m.start()])
        if ws:
            raw_start = raw_start + ws.start() + 1
        else:
            raw_start = m.start()  # no space found — start at match

    # Snap end back to the previous word boundary (drop partial word)
    if raw_end < len(clean):
        ws = re.search(r"\s(?=\S*$)", clean[m.end() : raw_end])
        if ws:
            raw_end = m.end() + ws.start()
        else:
            raw_end = m.end()  # no space found — end at match

    snippet = clean[raw_start:raw_end].strip()
    snippet = re.sub(r"\s+", " ", snippet)
    prefix = "…" if raw_start > 0 else ""
    suffix = "…" if raw_end < len(clean) else ""
    return f"{prefix}{snippet}{suffix}", matched_word


def _literal_pattern(label: str) -> re.Pattern:
    """Word-boundary match on the label text itself. The fallback for AI labels
    that have no keyword/alias pattern (e.g. an actor like 'Vidar stealer' that
    isn't a MITRE group), so they still get an evidence snippet."""
    return re.compile(
        r"(?<!\w)" + re.escape(label) + r"(?!\w)", re.IGNORECASE
    )


def extract_category_snippets(
    title: str | None,
    summary: str | None,
    text: str | None,
    categories: dict,
) -> dict:
    """Return one evidence snippet per matched category label."""
    # Search order: title/summary first (most signal-dense), then full text
    sources = [
        " ".join(filter(None, [title, summary])),
        text or "",
    ]

    result: dict[str, dict[str, str]] = {
        "countries": {},
        "sectors": {},
        "groups": {},
    }

    # (result key, labels, known-pattern map). A label with no known pattern
    # (AI-generated) falls back to a literal search for its own name.
    for key, pats in (
        ("countries", _COUNTRY_PATTERNS),
        ("sectors", _SECTOR_PATTERNS),
        ("groups", _GROUP_PATTERNS),
    ):
        for label in categories.get(key, []):
            pat = pats.get(label) or _literal_pattern(label)
            for corpus in sources:
                r = _get_snippet(corpus, pat)
                if r:
                    result[key][label] = {"text": r[0], "match": r[1]}
                    break

    return result
