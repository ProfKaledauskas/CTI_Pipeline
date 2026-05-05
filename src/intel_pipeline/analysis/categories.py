import re

# ── Sectors ───────────────────────────────────────────────────────────────────

SECTOR_KEYWORDS: dict[str, list[str]] = {
    "Financial": [
        "bank", "banking", "financial", "finance", "fintech", "stock exchange",
        "nasdaq", "nyse", "swift", "payment", "cryptocurrency", "crypto",
        "bitcoin", "blockchain", "atm", "credit card", "debit card", "wire transfer",
        "investment", "hedge fund", "insurance", "central bank", "federal reserve",
        "treasury", "brokerage", "trading platform", "forex", "lending",
    ],
    "Government": [
        "government", "ministry", "parliament", "senate", "congress", "federal agency",
        "department of", "intelligence agency", "military", "armed forces", "defense department",
        "homeland security", "election", "voting", "municipality", "state agency",
        "diplomatic", "embassy", "consulate", "nato", "interpol", "law enforcement",
        "police department", "fbi", "cia", "nsa", "gchq", "mossad", "fsb",
    ],
    "Technology": [
        "software", "hardware", "cloud computing", "saas", "microsoft", "google",
        "amazon web services", "aws", "apple", "meta", "oracle", "ibm", "cisco",
        "vmware", "salesforce", "semiconductor", "chip maker", "processor",
        "data center", "tech company", "technology company", "it company",
        "cybersecurity company", "open source software", "github", "zero-day",
        "software vulnerability", "patch", "firmware",
    ],
    "Healthcare": [
        "hospital", "healthcare", "health system", "clinic", "pharmacy",
        "pharmaceutical", "biotech", "drug maker", "patient data", "health record",
        "ehr", "electronic health record", "fda", "nhs", "vaccine",
        "medical device", "health insurance", "medicare", "medicaid",
    ],
    "Energy": [
        "energy", "oil", "gas", "petroleum", "pipeline", "power grid", "electricity",
        "utility", "nuclear", "renewable", "solar", "wind farm", "refinery",
        "opec", "lng", "coal", "power plant", "electrical grid", "scada",
    ],
    "Logistics": [
        "logistics", "shipping", "supply chain", "freight", "port", "airport",
        "aviation", "airline", "railway", "transportation", "cargo", "warehouse",
        "customs", "import", "export", "fleet management", "delivery",
    ],
    "Defense": [
        "defense contractor", "lockheed", "raytheon", "northrop", "bae systems",
        "general dynamics", "boeing defense", "weapons", "missile", "drone",
        "military contractor", "pentagon", "defense industry", "arms",
    ],
    "Telecommunications": [
        "telecom", "telecommunications", "mobile network", "5g", "carrier",
        "isp", "internet provider", "broadband", "wireless", "att", "verizon",
        "t-mobile", "vodafone", "telefonica", "operator", "cell tower",
    ],
    "Education": [
        "university", "college", "school", "education", "academic", "research institution",
        "student", "campus", "faculty", "k-12",
    ],
    "Critical Infrastructure": [
        "critical infrastructure", "industrial control", "ics", "ot network",
        "operational technology", "water treatment", "dam", "smart grid",
        "building automation", "plc", "hmi", "modbus", "dnp3",
    ],
}

# ── Countries ─────────────────────────────────────────────────────────────────
# Format: display name → list of match terms (name, adjective, demonym, aliases)

COUNTRY_TERMS: dict[str, list[str]] = {
    "Russia": ["russia", "russian", "kremlin", "moscow", "fsb", "gru", "svr", "cozy bear", "fancy bear"],
    "China": ["china", "chinese", "beijing", "prc", "people's republic of china", "pla", "mss"],
    "North Korea": ["north korea", "north korean", "dprk", "pyongyang", "lazarus"],
    "Iran": ["iran", "iranian", "tehran", "irgc", "islamic republic"],
    "United States": ["united states", "u.s.", "us government", "american", "washington d.c."],
    "Ukraine": ["ukraine", "ukrainian", "kyiv", "kiev"],
    "Israel": ["israel", "israeli", "tel aviv", "mossad", "unit 8200"],
    "United Kingdom": ["united kingdom", "uk", "britain", "british", "gchq", "london"],
    "Germany": ["germany", "german", "berlin", "bsi"],
    "France": ["france", "french", "paris", "anssi"],
    "India": ["india", "indian", "new delhi", "cert-in"],
    "Pakistan": ["pakistan", "pakistani", "islamabad"],
    "Turkey": ["turkey", "turkish", "ankara", "türkiye"],
    "Saudi Arabia": ["saudi arabia", "saudi", "riyadh"],
    "United Arab Emirates": ["united arab emirates", "uae", "abu dhabi", "dubai"],
    "Brazil": ["brazil", "brazilian", "brasília"],
    "Australia": ["australia", "australian", "canberra", "acsc"],
    "Canada": ["canada", "canadian", "ottawa", "cse", "cccs"],
    "Japan": ["japan", "japanese", "tokyo", "nisc"],
    "South Korea": ["south korea", "south korean", "republic of korea", "seoul", "kisa"],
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
    "South Africa": ["south africa", "south african", "johannesburg", "pretoria"],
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

# ── APT / Hacktivist Groups ────────────────────────────────────────────────────
# Format: canonical name → aliases (all lowercase for matching)

APT_GROUPS: dict[str, list[str]] = {
    # Russia-nexus
    "APT28": ["apt28", "fancy bear", "sofacy", "pawn storm", "strontium", "tsar team", "sednit"],
    "APT29": ["apt29", "cozy bear", "the dukes", "nobelium", "midnight blizzard", "yttrium", "cozy duke"],
    "Sandworm": ["sandworm", "voodoo bear", "iridium", "seashell blizzard", "telebots", "electrum"],
    "Turla": ["turla", "snake", "uroburos", "venomous bear", "secret blizzard", "waterbug", "krypton"],
    "Gamaredon": ["gamaredon", "primitive bear", "armageddon", "shuckworm", "actinium"],
    "Callisto": ["callisto", "seaborgium", "star blizzard", "coldriver", "dancing salome"],
    "INDRIK SPIDER": ["indrik spider", "evil corp", "dridex gang"],
    "CARBON SPIDER": ["carbon spider", "fin7", "carbanak"],

    # China-nexus
    "APT1": ["apt1", "comment crew", "comment panda", "unit 61398", "shady rat"],
    "APT10": ["apt10", "stone panda", "menupass", "cloud hopper", "potassium"],
    "APT3": ["apt3", "gothic panda", "unc0251", "buckeye", "tin baron"],
    "APT40": ["apt40", "bronze mohawk", "temp.periscope", "leviathan", "gadolinium", "kryptonite panda"],
    "APT41": ["apt41", "winnti", "double dragon", "barium", "earth baku", "wicked panda"],
    "Volt Typhoon": ["volt typhoon", "bronze silhouette", "vanguard panda", "dev-0391"],
    "Salt Typhoon": ["salt typhoon", "ghost emperor", "famed sparrow", "earth estries"],
    "Mustang Panda": ["mustang panda", "bronze president", "earth preta", "temp.hex", "lucky mouse"],
    "APT15": ["apt15", "ke3chang", "vixen panda", "nickel", "mirage"],
    "APT31": ["apt31", "zirconium", "judgment panda", "hurricane panda"],
    "Hafnium": ["hafnium"],

    # North Korea-nexus
    "Lazarus Group": ["lazarus group", "lazarus", "hidden cobra", "zinc", "diamond sleet", "guardians of peace", "whois team"],
    "Kimsuky": ["kimsuky", "thallium", "emerald sleet", "velvet chollima", "black banshee"],
    "Bluenoroff": ["bluenoroff", "stardust chollima", "copernicium"],
    "Andariel": ["andariel", "onyx sleet", "silent chollima", "plutonium"],
    "APT37": ["apt37", "reaper", "group123", "starcraft", "scarecrow", "ricochet chollima"],
    "APT38": ["apt38", "nickel gladstone"],

    # Iran-nexus
    "APT33": ["apt33", "refined kitten", "holmium", "elfin", "peach sandstorm"],
    "APT34": ["apt34", "oilrig", "helix kitten", "crambus", "hazel sandstorm"],
    "APT35": ["apt35", "charming kitten", "phosphorus", "mint sandstorm", "ta453", "newscaster"],
    "APT39": ["apt39", "chafer", "remix kitten", "cotton sandstorm"],
    "MuddyWater": ["muddywater", "mercury", "static kitten", "mango sandstorm", "seedworm"],
    "Agrius": ["agrius", "pink sandstorm", "americium", "deadwood", "blackshadow"],

    # Pakistan-nexus
    "APT36": ["apt36", "transparent tribe", "projectm", "mythic leopard", "operation c-major"],

    # Vietnam-nexus
    "APT32": ["apt32", "ocean lotus", "canvas cyclone", "cobalt kitty"],

    # India-nexus
    "SideWinder": ["sidewinder", "rattlesnake", "razor tiger", "apt-c-17", "t-apt-04"],

    # Multi/Unknown nexus
    "FIN7": ["fin7", "carbanak group", "navigator group"],
    "FIN8": ["fin8", "syssphinx"],
    "Scattered Spider": ["scattered spider", "unc3944", "octo tempest", "starfraud", "muddledlibra"],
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

# ── Matching engine ────────────────────────────────────────────────────────────

def _build_pattern(terms: list[str]) -> re.Pattern:
    sorted_terms = sorted(terms, key=len, reverse=True)
    escaped = [re.escape(t) for t in sorted_terms]
    return re.compile(r"(?<!\w)(?:" + "|".join(escaped) + r")(?!\w)", re.IGNORECASE)

_SECTOR_PATTERNS: dict[str, re.Pattern] = {
    sector: _build_pattern(kws) for sector, kws in SECTOR_KEYWORDS.items()
}

_COUNTRY_PATTERNS: dict[str, re.Pattern] = {
    country: _build_pattern(terms) for country, terms in COUNTRY_TERMS.items()
}

_GROUP_PATTERNS: dict[str, re.Pattern] = {
    group: _build_pattern(aliases) for group, aliases in APT_GROUPS.items()
}


def extract_categories(
    title: str | None,
    summary: str | None,
    text: str | None,
) -> dict:
    # Title + summary weighted higher: duplicate them so they match more readily
    corpus = " ".join(filter(None, [title, summary, title, summary, text]))

    countries: list[str] = []
    for country, pat in _COUNTRY_PATTERNS.items():
        if pat.search(corpus):
            countries.append(country)

    sectors: list[str] = []
    for sector, pat in _SECTOR_PATTERNS.items():
        if pat.search(corpus):
            sectors.append(sector)

    groups: list[str] = []
    for group, pat in _GROUP_PATTERNS.items():
        if pat.search(corpus):
            groups.append(group)

    return {
        "countries": sorted(countries),
        "sectors": sorted(sectors),
        "groups": sorted(groups),
    }
