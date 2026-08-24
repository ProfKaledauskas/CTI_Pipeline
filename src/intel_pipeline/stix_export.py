"""Convert an enriched article into a STIX 2.1 bundle for OpenCTI.

Maps the pipeline's extracted data onto STIX objects:

    IOCs (indicators_json)        STIX object(s)
    --------------------------    ---------------------------------------
    ips        1.2.3.4            IPv4Address SCO + Indicator (based-on)
    hashes     <md5/sha1/sha256>  File SCO       + Indicator (based-on)
    emails     x@y.com            EmailAddress   + Indicator (based-on)
    cves       CVE-2026-1234      Vulnerability SDO

    categories_json               STIX object
    --------------------------    ---------------------------------------
    groups     APT29              Intrusion-Set SDO
    countries  Russia             Location SDO   (x_opencti_location_type)
    sectors    Government         Identity SDO   (identity_class="class")

Everything is grouped by a Report SDO (the article), attributed to a single
author Identity for provenance, and linked with relationships:
Indicator based-on Observable; Indicator indicates Intrusion-Set;
Intrusion-Set targets Location / sector Identity.

Deterministic IDs come from pycti's generate_id helpers so re-ingesting the
same article / IOC deduplicates inside OpenCTI instead of creating copies.
"""

import json
from datetime import datetime, timezone

import pycti
import stix2

# Provenance: every object this platform emits is authored by this Identity.
AUTHOR_NAME = "CTI Aggregation Pipeline"
_AUTHOR_ID = pycti.Identity.generate_id(AUTHOR_NAME, "organization")

_HASH_ALGO = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}


def default_author() -> stix2.Identity:
    return stix2.Identity(
        id=_AUTHOR_ID,
        name=AUTHOR_NAME,
        identity_class="organization",
        description="Automated multi-source threat-intel aggregator.",
    )


def _as_dict(value) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return {}
    return {}


def _stix_escape(value: str) -> str:
    """Escape a value for use inside a STIX pattern single-quoted string."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def article_to_bundle(
    article: dict,
    author: stix2.Identity | None = None,
) -> stix2.Bundle:
    """Build a STIX 2.1 bundle from one enriched article row.

    ``article`` accepts the DB row shape: url, title, summary, published_at,
    source_name, plus indicators_json / categories_json (str or already-parsed
    dict under ``indicators`` / ``categories``).
    """
    author = author or default_author()
    author_ref = author.id
    published = article.get("published_at") or datetime.now(timezone.utc)
    if isinstance(published, str):
        published = datetime.fromisoformat(published)

    indicators = article.get("indicators") or _as_dict(
        article.get("indicators_json")
    )
    categories = article.get("categories") or _as_dict(
        article.get("categories_json")
    )

    objects: list = [author]
    content_refs: list[str] = []  # goes into Report.object_refs
    indicator_ids: list[str] = []
    intrusion_ids: list[str] = []
    location_ids: list[str] = []
    sector_ids: list[str] = []

    def add(obj):
        objects.append(obj)
        content_refs.append(obj.id)
        return obj

    def make_indicator(pattern: str, name: str, obs) -> None:
        add(obs)  # the Observable (SCO)
        ind = stix2.Indicator(
            id=pycti.Indicator.generate_id(pattern),
            name=name,
            pattern=pattern,
            pattern_type="stix",
            valid_from=published,
            created_by_ref=author_ref,
        )
        add(ind)
        indicator_ids.append(ind.id)
        # Indicator based-on its Observable
        add(_relationship("based-on", ind.id, obs.id, author_ref))

    # --- IOCs -------------------------------------------------------------
    for ip in indicators.get("ips", []):
        pattern = f"[ipv4-addr:value='{_stix_escape(ip)}']"
        make_indicator(pattern, ip, stix2.IPv4Address(value=ip))

    for h in indicators.get("hashes", []):
        algo = _HASH_ALGO.get(len(h))
        if not algo:
            continue
        pattern = f"[file:hashes.'{algo}'='{_stix_escape(h)}']"
        make_indicator(pattern, h, stix2.File(hashes={algo: h}))

    for email in indicators.get("emails", []):
        pattern = f"[email-addr:value='{_stix_escape(email)}']"
        make_indicator(pattern, email, stix2.EmailAddress(value=email))

    for cve in indicators.get("cves", []):
        add(
            stix2.Vulnerability(
                id=pycti.Vulnerability.generate_id(cve),
                name=cve,
                created_by_ref=author_ref,
            )
        )

    # --- Categories -------------------------------------------------------
    for group in categories.get("groups", []):
        iset = stix2.IntrusionSet(
            id=pycti.IntrusionSet.generate_id(group),
            name=group,
            created_by_ref=author_ref,
        )
        add(iset)
        intrusion_ids.append(iset.id)

    for country in categories.get("countries", []):
        loc = stix2.Location(
            id=pycti.Location.generate_id(country, "Country"),
            name=country,
            country=country,
            created_by_ref=author_ref,
            allow_custom=True,
            x_opencti_location_type="Country",
        )
        add(loc)
        location_ids.append(loc.id)

    for sector in categories.get("sectors", []):
        ident = stix2.Identity(
            id=pycti.Identity.generate_id(sector, "class"),
            name=sector,
            identity_class="class",
            created_by_ref=author_ref,
        )
        add(ident)
        sector_ids.append(ident.id)

    # --- Relationships between entities -----------------------------------
    for iset_id in intrusion_ids:
        for ind_id in indicator_ids:
            add(_relationship("indicates", ind_id, iset_id, author_ref))
        for loc_id in location_ids:
            add(_relationship("targets", iset_id, loc_id, author_ref))
        for sec_id in sector_ids:
            add(_relationship("targets", iset_id, sec_id, author_ref))

    # --- Report grouping it all together ----------------------------------
    url = article.get("url", "")
    name = article.get("title") or url or "Untitled report"
    if not content_refs:
        # No IOCs/categories extracted — keep the source URL as an Observable
        # so the Report still has a valid, non-empty object_refs.
        obs = stix2.URL(value=url) if url else None
        if obs is not None:
            add(obs)

    ext_refs = []
    if url:
        ext_refs.append(
            stix2.ExternalReference(
                source_name=article.get("source_name") or "source",
                url=url,
                description=article.get("title") or None,
            )
        )

    report = stix2.Report(
        id=pycti.Report.generate_id(name, published),
        name=name,
        report_types=["threat-report"],
        published=published,
        description=(article.get("summary") or "") or None,
        object_refs=content_refs or [author_ref],
        external_references=ext_refs or None,
        created_by_ref=author_ref,
        allow_custom=True,
    )
    objects.append(report)

    return stix2.Bundle(objects=objects, allow_custom=True)


def _relationship(rel_type, source_ref, target_ref, author_ref):
    return stix2.Relationship(
        id=pycti.StixCoreRelationship.generate_id(
            rel_type, source_ref, target_ref
        ),
        relationship_type=rel_type,
        source_ref=source_ref,
        target_ref=target_ref,
        created_by_ref=author_ref,
    )
