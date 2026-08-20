"""
Load MITRE ATT&CK group data and build an alias dict compatible
with categories.py.

The STIX bundle is downloaded once to MITRE_BUNDLE_PATH and refreshed when it
exceeds MITRE_BUNDLE_MAX_AGE_DAYS days old.
Set INTEL_MITRE_BUNDLE_MAX_AGE_DAYS=0
to disable automatic refresh.
"""

import logging
import time
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Bundle download
# ---------------------------------------------------------------------------


def _bundle_needs_refresh(path: Path, max_age_days: int) -> bool:
    if not path.exists():
        return True
    if max_age_days <= 0:
        return False
    age_days = (time.time() - path.stat().st_mtime) / 86400
    return age_days > max_age_days


def _download_bundle(url: str, dest: Path) -> None:
    import urllib.request

    dest.parent.mkdir(parents=True, exist_ok=True)
    logger.info("Downloading MITRE ATT&CK bundle from %s", url)
    tmp = dest.with_suffix(".tmp")
    try:
        urllib.request.urlretrieve(url, tmp)
        tmp.replace(dest)
        logger.info("MITRE ATT&CK bundle saved to %s", dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def ensure_bundle(url: str, dest: Path, max_age_days: int) -> None:
    if _bundle_needs_refresh(dest, max_age_days):
        _download_bundle(url, dest)


# ---------------------------------------------------------------------------
# Group data extraction
# ---------------------------------------------------------------------------


def _load_mitre_groups(bundle_path: Path) -> dict[str, list[str]]:
    """
    Parse the ATT&CK STIX bundle and return:
        {canonical_name: [alias1, alias2, ...]}  (all aliases lowercase)

    'canonical_name' is the ATT&CK group name (e.g. 'APT29').
    The canonical name itself is included as an alias so the matcher
    always finds at least one term.
    """
    from mitreattack.stix20 import MitreAttackData

    mitre = MitreAttackData(str(bundle_path))
    groups = mitre.get_groups()

    result: dict[str, list[str]] = {}
    for g in groups:
        # Skip revoked/deprecated entries
        if getattr(g, "revoked", False) or getattr(
            g, "x_mitre_deprecated", False
        ):
            continue

        name: str = g.get("name", "")
        if not name:
            continue

        raw_aliases: list[str] = list(getattr(g, "aliases", []) or [])

        # aliases list from ATT&CK already includes the primary name;
        # deduplicate and normalise to lowercase
        all_terms: list[str] = list(
            {a.lower() for a in raw_aliases if a} | {name.lower()}
        )
        result[name] = sorted(all_terms)

    logger.info("Loaded %d ATT&CK groups from bundle", len(result))
    return result


# ---------------------------------------------------------------------------
# Public singleton — called once at module import from categories.py
# ---------------------------------------------------------------------------


def build_apt_groups(
    bundle_path: Path, bundle_url: str, max_age_days: int
) -> dict[str, list[str]]:
    """
    Download (if needed) and parse the ATT&CK bundle.

    Falls back to an empty dict on any error so the pipeline can still start
    without network access; the hardcoded fallback in categories.py takes over.
    """
    try:
        ensure_bundle(bundle_url, bundle_path, max_age_days)
        return _load_mitre_groups(bundle_path)
    except Exception:
        logger.exception(
            "Failed to load MITRE ATT&CK groups — using hardcoded list"
        )
        return {}
