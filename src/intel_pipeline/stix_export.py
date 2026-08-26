"""Convert an enriched article into a STIX 2.1 bundle for OpenCTI.

Maps the pipeline's extracted data onto STIX objects:

    indicators_json               STIX object(s)
    --------------------------    ---------------------------------------
    ips        1.2.3.4 / v6       IPv4/IPv6-Addr SCO + Indicator (based-on)
    hashes     md5/sha1/sha256    File SCO           + Indicator (based-on)
    emails     x@y.com            EmailAddress       + Indicator (based-on)
    domains    evil.ru            DomainName         + Indicator (based-on)
    urls       http://evil.ru/x   URL                + Indicator (based-on)
    onion      abc..onion         DomainName         + Indicator (based-on)
    crypto     bc1q.. / 0x..      Cryptocurrency-Wallet + Indicator
    registry   HKLM\\...           Windows-Registry-Key
    cves       CVE-2026-1234      Vulnerability SDO
    ttps       T1059.003          Attack-Pattern SDO (x_mitre_id)
    handles    @actor             User-Account (only when enabled upstream)

    categories_json               STIX object
    --------------------------    ---------------------------------------
    groups     APT29              Intrusion-Set SDO
    countries  Russia             Location SDO   (x_opencti_location_type)
    sectors    Government         Identity SDO   (identity_class="class")

Everything is grouped by a Report SDO (the article), attributed to a single
author Identity, and linked: Indicator based-on Observable; Indicator
indicates Intrusion-Set; Intrusion-Set targets Location/sector Identity and
uses Attack-Pattern. Deterministic pycti IDs make OpenCTI dedup on re-ingest.
"""

import json
import logging
from datetime import datetime, timezone

import pycti
import stix2

logger = logging.getLogger(__name__)

AUTHOR_NAME = "CTI Aggregation Pipeline"
_AUTHOR_ID = pycti.Identity.generate_id(AUTHOR_NAME, "organization")

_HASH_ALGO = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}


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


def _esc(value: str) -> str:
    """Escape a value for a STIX pattern single-quoted string."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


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


def _conf_kw(score) -> dict:
    """STIX ``confidence`` kwargs (int 0-100) from an AI score (0.0-1.0).

    Empty when there is no score, so the property is simply omitted rather
    than defaulted."""
    if score is None:
        return {}
    try:
        pct = int(round(float(score) * 100))
    except (TypeError, ValueError):
        return {}
    return {"confidence": max(0, min(100, pct))}


def article_to_bundle(
    article: dict,
    author: stix2.Identity | None = None,
) -> stix2.Bundle:
    """Build a STIX 2.1 bundle from one enriched article row.

    ``article`` accepts the DB row shape: url, title, summary, published_at,
    source_name, plus indicators_json / categories_json (str or parsed dict
    under ``indicators`` / ``categories``).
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

    # Optional rich IOC records ({value, confidence, ...}) carry per-IOC
    # confidence into OpenCTI; fall back to no confidence from the flat blob.
    conf_by_value: dict[str, int] = {}
    for rec in article.get("iocs") or []:
        value = rec["value"] if isinstance(rec, dict) else rec.value
        conf = rec["confidence"] if isinstance(rec, dict) else rec.confidence
        conf_by_value[str(value).lower()] = int(conf)

    objects: list = [author]
    content_refs: list[str] = []
    indicator_ids: list[str] = []
    intrusion_ids: list[str] = []
    location_ids: list[str] = []
    sector_ids: list[str] = []
    attack_ids: list[str] = []

    def add(obj):
        objects.append(obj)
        content_refs.append(obj.id)
        return obj

    def make_indicator(pattern: str, name: str, obs) -> None:
        add(obs)
        extra = {}
        confidence = conf_by_value.get(str(name).lower())
        if confidence is not None:
            extra["confidence"] = confidence
        ind = stix2.Indicator(
            id=pycti.Indicator.generate_id(pattern),
            name=name,
            pattern=pattern,
            pattern_type="stix",
            valid_from=published,
            created_by_ref=author_ref,
            **extra,
        )
        add(ind)
        indicator_ids.append(ind.id)
        add(_relationship("based-on", ind.id, obs.id, author_ref))

    def guard(fn):
        """Run one IOC's object-building; skip it if STIX rejects the value."""
        try:
            fn()
        except Exception as exc:
            logger.debug("Skipping malformed IOC: %s", exc)

    # --- Network / file / wallet IOCs ------------------------------------
    for ip in indicators.get("ips", []):
        if ":" in ip:
            guard(
                lambda ip=ip: make_indicator(
                    f"[ipv6-addr:value='{_esc(ip)}']",
                    ip,
                    stix2.IPv6Address(value=ip),
                )
            )
        else:
            guard(
                lambda ip=ip: make_indicator(
                    f"[ipv4-addr:value='{_esc(ip)}']",
                    ip,
                    stix2.IPv4Address(value=ip),
                )
            )

    for h in indicators.get("hashes", []):
        algo = _HASH_ALGO.get(len(h))
        if not algo:
            continue
        guard(
            lambda h=h, algo=algo: make_indicator(
                f"[file:hashes.'{algo}'='{_esc(h)}']",
                h,
                stix2.File(hashes={algo: h}),
            )
        )

    for email in indicators.get("emails", []):
        guard(
            lambda email=email: make_indicator(
                f"[email-addr:value='{_esc(email)}']",
                email,
                stix2.EmailAddress(value=email),
            )
        )

    for domain in indicators.get("domains", []):
        guard(
            lambda domain=domain: make_indicator(
                f"[domain-name:value='{_esc(domain)}']",
                domain,
                stix2.DomainName(value=domain),
            )
        )

    for onion in indicators.get("onion", []):
        host = onion if onion.endswith(".onion") else f"{onion}.onion"
        guard(
            lambda host=host: make_indicator(
                f"[domain-name:value='{_esc(host)}']",
                host,
                stix2.DomainName(value=host),
            )
        )

    for u in indicators.get("urls", []):
        guard(
            lambda u=u: make_indicator(
                f"[url:value='{_esc(u)}']", u, stix2.URL(value=u)
            )
        )

    for wallet in indicators.get("crypto", []):
        value = wallet.get("value", "")
        if not value:
            continue
        guard(
            lambda value=value, kind=wallet.get("kind", "wallet"): (
                make_indicator(
                    f"[cryptocurrency-wallet:value='{_esc(value)}']",
                    f"{kind}:{value}",
                    pycti.CustomObservableCryptocurrencyWallet(value=value),
                )
            )
        )

    for rk in indicators.get("registry", []):
        guard(lambda rk=rk: add(stix2.WindowsRegistryKey(key=rk)))

    for handle in indicators.get("handles", []):
        value = handle.get("value", "")
        if value:
            guard(
                lambda value=value: add(stix2.UserAccount(account_login=value))
            )

    # --- Vulnerabilities & TTPs -------------------------------------------
    for cve in indicators.get("cves", []):
        guard(
            lambda cve=cve: add(
                stix2.Vulnerability(
                    id=pycti.Vulnerability.generate_id(cve),
                    name=cve,
                    created_by_ref=author_ref,
                )
            )
        )

    for ttp in indicators.get("ttps", []):

        def _mk(ttp=ttp):
            ap = stix2.AttackPattern(
                id=pycti.AttackPattern.generate_id(ttp, ttp),
                name=ttp,
                created_by_ref=author_ref,
                external_references=[
                    stix2.ExternalReference(
                        source_name="mitre-attack", external_id=ttp
                    )
                ],
                allow_custom=True,
                x_mitre_id=ttp,
            )
            add(ap)
            attack_ids.append(ap.id)

        guard(_mk)

    # --- Categories -------------------------------------------------------
    # AI attribution confidence (0.0-1.0 per label) -> STIX confidence (0-100).
    label_conf = categories.get("confidence") or {}
    actor_conf = label_conf.get("actors") or {}
    country_conf = label_conf.get("countries") or {}
    sector_conf = label_conf.get("sectors") or {}

    for group in categories.get("groups", []):
        iset = stix2.IntrusionSet(
            id=pycti.IntrusionSet.generate_id(group),
            name=group,
            created_by_ref=author_ref,
            **_conf_kw(actor_conf.get(group)),
        )
        add(iset)
        intrusion_ids.append(iset.id)

    for country in categories.get("countries", []):
        guard(
            lambda country=country: location_ids.append(
                add(
                    stix2.Location(
                        id=pycti.Location.generate_id(country, "Country"),
                        name=country,
                        country=country,
                        created_by_ref=author_ref,
                        allow_custom=True,
                        x_opencti_location_type="Country",
                        **_conf_kw(country_conf.get(country)),
                    )
                ).id
            )
        )

    for sector in categories.get("sectors", []):
        ident = stix2.Identity(
            id=pycti.Identity.generate_id(sector, "class"),
            name=sector,
            identity_class="class",
            created_by_ref=author_ref,
            **_conf_kw(sector_conf.get(sector)),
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
        for ap_id in attack_ids:
            add(_relationship("uses", iset_id, ap_id, author_ref))

    # --- Report grouping it all together ----------------------------------
    url = article.get("url", "")
    name = article.get("title") or url or "Untitled report"
    if not content_refs and url:
        guard(lambda: add(stix2.URL(value=url)))

    ext_refs = None
    if url:
        ext_refs = [
            stix2.ExternalReference(
                source_name=article.get("source_name") or "source",
                url=url,
                description=article.get("title") or None,
            )
        ]

    # Report confidence: prefer the AI's whole-article assessment, else fall
    # back to the strongest per-IOC confidence.
    report_extra = {}
    overall_conf = _conf_kw(label_conf.get("overall")).get("confidence")
    if overall_conf is not None:
        report_extra["confidence"] = overall_conf
    elif conf_by_value:
        report_extra["confidence"] = max(conf_by_value.values())

    report = stix2.Report(
        id=pycti.Report.generate_id(name, published),
        name=name,
        report_types=["threat-report"],
        published=published,
        description=(article.get("summary") or "") or None,
        object_refs=content_refs or [author_ref],
        external_references=ext_refs,
        created_by_ref=author_ref,
        allow_custom=True,
        **report_extra,
    )
    objects.append(report)

    return stix2.Bundle(objects=objects, allow_custom=True)
