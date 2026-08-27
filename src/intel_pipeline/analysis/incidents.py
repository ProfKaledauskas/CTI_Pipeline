"""Incident clustering — group articles that describe the same event/campaign.

Union-find over two kinds of links, both constrained to a time window so a
long-lived indicator can't chain unrelated stories months apart:

  * a shared strong IOC (file hash, IP, domain, URL, onion, crypto wallet)
  * a shared actor AND a shared CVE (weaker signals only count together)

Articles that share a link and fall within ``window_days`` of each other are
merged; the connected components with two or more articles become incidents.
An IOC cited by more than ``max_fanout`` articles is treated as too generic to
link on. The whole thing is a periodic full recompute.
"""

import hashlib
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from ..config import (
    AI_INCIDENT_SUMMARY_ENABLED,
    AI_INCIDENT_SUMMARY_MAX_PER_RUN,
    INCIDENT_MAX_IOC_FANOUT,
    INCIDENT_WINDOW_DAYS,
)
from ..utils import is_periodic_digest
from .ai_labeler import summarize_incident

logger = logging.getLogger(__name__)

# Actor+CVE is a weaker signal than a concrete IOC, so it links only tight
# groups: a (actor, CVE) pair shared by at most this many articles. A common
# CVE cited alongside a common actor across dozens of stories won't cluster.
_ACTOR_CVE_MAX_FANOUT = 6

# Legitimate services routinely abused by malware (Telegram/Steam/GitHub/…).
# They are valid IOCs to record, but as shared infrastructure they link
# unrelated campaigns, so they are excluded from clustering edges only.
_GENERIC_LINK_DOMAINS = frozenset({
    "steamcommunity.com", "telegram.me", "t.me", "telegram.org",
    "github.com", "gist.github.com", "raw.githubusercontent.com",
    "pastebin.com", "discord.com", "discord.gg", "discordapp.com",
    "cdn.discordapp.com", "bit.ly", "tinyurl.com", "google.com",
    "googleusercontent.com", "drive.google.com", "cloudflare.com",
    "amazonaws.com", "s3.amazonaws.com", "youtube.com", "youtu.be",
    "twitter.com", "x.com", "facebook.com", "linkedin.com", "medium.com",
    "archive.org", "virustotal.com", "dropbox.com", "onedrive.live.com",
})


def _is_generic_link(ioc_type: str, value: str) -> bool:
    """True for well-known shared services that shouldn't link campaigns."""
    v = value.lower()
    if ioc_type == "domain":
        return v in _GENERIC_LINK_DOMAINS
    if ioc_type == "url":
        return any(g in v for g in _GENERIC_LINK_DOMAINS)
    return False

# Concrete IOCs that meaningfully tie articles to the same operation. CVEs are
# intentionally excluded here (too broad alone) — they link only via actor+CVE.
_STRONG_IOC_TYPES = (
    "sha256", "sha1", "md5", "ipv4", "ipv6", "ipv4-cidr",
    "domain", "url", "onion", "bitcoin", "ethereum", "monero", "zcash",
)

_FAR_FUTURE = datetime.max.replace(tzinfo=timezone.utc)


class _DSU:
    """Disjoint-set union with path compression."""

    def __init__(self):
        self.parent: dict[int, int] = {}

    def find(self, x: int) -> int:
        self.parent.setdefault(x, x)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def cluster_incidents(
    pool, window_days: int | None = None, max_fanout: int | None = None
) -> dict:
    """Recompute incident clusters over all enriched primaries. Returns
    {"incidents": n, "clustered_articles": m}."""
    window = timedelta(days=window_days or INCIDENT_WINDOW_DAYS)
    max_fanout = max_fanout or INCIDENT_MAX_IOC_FANOUT

    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, COALESCE(published_at, first_seen_at) AS dt,
                       source_id, title, summary, ai_summary, categories_json
                FROM articles
                WHERE status = 'enriched' AND canonical_id IS NULL
                """
            )
            arts = {r["id"]: r for r in cur.fetchall()}

            cur.execute(
                """
                SELECT ai.article_id AS aid, i.ioc_type AS t, i.value AS v
                FROM article_indicators ai
                JOIN indicators i ON i.id = ai.indicator_id
                JOIN articles a ON a.id = ai.article_id
                WHERE a.status = 'enriched' AND a.canonical_id IS NULL
                  AND i.ioc_type = ANY(%s)
                """,
                (list(_STRONG_IOC_TYPES),),
            )
            strong_rows = cur.fetchall()

            cur.execute(
                """
                SELECT ai.article_id AS aid, i.value AS v
                FROM article_indicators ai
                JOIN indicators i ON i.id = ai.indicator_id
                JOIN articles a ON a.id = ai.article_id
                WHERE a.status = 'enriched' AND a.canonical_id IS NULL
                  AND i.ioc_type = 'cve'
                """
            )
            cve_rows = cur.fetchall()

    # Digest / roundup articles aggregate IOCs + CVEs from many unrelated
    # stories; as nodes they hub distinct incidents together, so drop them.
    arts = {
        aid: r for aid, r in arts.items()
        if not is_periodic_digest(r["title"])
    }
    if not arts:
        return {"incidents": 0, "clustered_articles": 0}
    strong_rows = [r for r in strong_rows if r["aid"] in arts]
    cve_rows = [r for r in cve_rows if r["aid"] in arts]

    # Per-article actors (from categories) and CVEs.
    actors: dict[int, set[str]] = {}
    for aid, r in arts.items():
        raw = r["categories_json"]
        try:
            cats = json.loads(raw) if raw else {}
        except (json.JSONDecodeError, TypeError):
            cats = {}
        actors[aid] = set(cats.get("groups") or [])

    cves_by_art: dict[int, set[str]] = defaultdict(set)
    for r in cve_rows:
        cves_by_art[r["aid"]].add(r["v"])

    by_ioc: dict[tuple[str, str], set[int]] = defaultdict(set)
    for r in strong_rows:
        if _is_generic_link(r["t"], r["v"]):
            continue
        by_ioc[(r["t"], r["v"])].add(r["aid"])

    dsu = _DSU()
    for aid in arts:
        dsu.find(aid)

    def dt_of(aid: int):
        return arts[aid]["dt"]

    def union_window(aids: list[int]) -> None:
        """Union articles sharing a link, but only consecutive ones within the
        time window (a gap wider than the window splits the cluster)."""
        ordered = sorted(
            (a for a in aids if arts.get(a) and dt_of(a)), key=dt_of
        )
        for prev, cur_a in zip(ordered, ordered[1:]):
            if dt_of(cur_a) - dt_of(prev) <= window:
                dsu.union(prev, cur_a)

    # Strong-IOC edges.
    for aids in by_ioc.values():
        if 2 <= len(aids) <= max_fanout:
            union_window(list(aids))

    # Actor + CVE edges (both required).
    by_actor_cve: dict[tuple[str, str], set[int]] = defaultdict(set)
    for aid in arts:
        for group in actors.get(aid, ()):
            for cve in cves_by_art.get(aid, ()):
                by_actor_cve[(group, cve)].add(aid)
    for aids in by_actor_cve.values():
        if 2 <= len(aids) <= _ACTOR_CVE_MAX_FANOUT:
            union_window(list(aids))

    # Components with >= 2 articles are incidents.
    comps: dict[int, list[int]] = defaultdict(list)
    for aid in arts:
        comps[dsu.find(aid)].append(aid)
    incidents = {
        root: members for root, members in comps.items() if len(members) >= 2
    }

    # Which strong IOCs actually hold each incident together.
    key_iocs: dict[int, Counter] = defaultdict(Counter)
    for (ioc_type, value), aids in by_ioc.items():
        if not (2 <= len(aids) <= max_fanout):
            continue
        per_root = Counter(dsu.find(a) for a in aids)
        for root, cnt in per_root.items():
            if root in incidents and cnt >= 2:
                key_iocs[root][f"{ioc_type}:{value}"] = cnt

    # AI descriptions, cached by exact membership so a recompute only pays for
    # clusters that are new or whose article set changed.
    member_hashes = {
        root: _members_hash(members) for root, members in incidents.items()
    }
    descriptions: dict[int, str] = {}
    if AI_INCIDENT_SUMMARY_ENABLED:
        descriptions = _incident_descriptions(
            pool, incidents, arts, member_hashes
        )

    written = _write_incidents(
        pool, incidents, arts, actors, cves_by_art, key_iocs,
        descriptions, member_hashes,
    )
    clustered = sum(len(m) for m in incidents.values())
    logger.info(
        "Incident clustering: %s incidents over %s articles",
        written,
        clustered,
    )
    return {"incidents": written, "clustered_articles": clustered}


def _members_hash(members) -> str:
    """Stable fingerprint of a cluster's article set (order-independent)."""
    joined = ",".join(str(a) for a in sorted(members))
    return hashlib.sha1(joined.encode()).hexdigest()


def _incident_descriptions(
    pool, incidents, arts, member_hashes
) -> dict[int, str]:
    """Return {root: description}. Reuses the stored description for any cluster
    whose membership is unchanged; generates (up to a per-run cap) for the rest
    from the members' AI/RSS summaries."""
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT members_hash, description FROM incidents "
                "WHERE members_hash IS NOT NULL AND description IS NOT NULL"
            )
            cache = {
                r["members_hash"]: r["description"] for r in cur.fetchall()
            }

    out: dict[int, str] = {}
    generated = 0
    for root, members in incidents.items():
        cached = cache.get(member_hashes[root])
        if cached:
            out[root] = cached
            continue
        if generated >= AI_INCIDENT_SUMMARY_MAX_PER_RUN:
            continue  # leave blank; a later recompute fills it in
        ordered = sorted(
            members,
            key=lambda a: arts[a]["dt"] or _FAR_FUTURE,
            reverse=True,
        )
        payload = [
            {
                "title": arts[a]["title"],
                "summary": arts[a].get("ai_summary")
                or arts[a].get("summary"),
            }
            for a in ordered
        ]
        desc = summarize_incident(payload)
        if desc:
            out[root] = desc
            generated += 1
    if generated:
        logger.info("Generated %s new incident descriptions", generated)
    return out


def _write_incidents(
    pool, incidents, arts, actors, cves_by_art, key_iocs,
    descriptions=None, member_hashes=None,
) -> int:
    """Replace the incidents table and re-point articles at their cluster."""
    descriptions = descriptions or {}
    member_hashes = member_hashes or {}
    with pool.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE articles SET incident_id = NULL "
                "WHERE incident_id IS NOT NULL"
            )
            cur.execute("DELETE FROM incidents")

            written = 0
            for root, members in incidents.items():
                dts = [arts[a]["dt"] for a in members if arts[a]["dt"]]
                first = min(dts) if dts else None
                last = max(dts) if dts else None
                sources = {
                    arts[a]["source_id"]
                    for a in members
                    if arts[a]["source_id"] is not None
                }
                actor_ctr: Counter = Counter()
                cve_ctr: Counter = Counter()
                for a in members:
                    actor_ctr.update(actors.get(a, ()))
                    cve_ctr.update(cves_by_art.get(a, ()))
                earliest = min(
                    members, key=lambda a: arts[a]["dt"] or _FAR_FUTURE
                )
                title = arts[earliest]["title"]
                top_actors = [a for a, _ in actor_ctr.most_common(5)]
                top_cves = [c for c, _ in cve_ctr.most_common(10)]
                kio = [k for k, _ in key_iocs[root].most_common(10)]

                cur.execute(
                    """
                    INSERT INTO incidents (
                        article_count, source_count, first_seen_at,
                        last_seen_at, title, description, members_hash,
                        top_actors_json, top_cves_json,
                        key_iocs_json, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
                    RETURNING id
                    """,
                    (
                        len(members),
                        len(sources),
                        first,
                        last,
                        title,
                        descriptions.get(root) or None,
                        member_hashes.get(root),
                        json.dumps(top_actors),
                        json.dumps(top_cves),
                        json.dumps(kio),
                    ),
                )
                incident_id = cur.fetchone()["id"]
                cur.execute(
                    "UPDATE articles SET incident_id = %s WHERE id = ANY(%s)",
                    (incident_id, members),
                )
                written += 1
        conn.commit()
    return written
