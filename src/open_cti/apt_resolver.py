import logging

from pycti import OpenCTIApiClient

logger = logging.getLogger(__name__)


def resolve_group(client: OpenCTIApiClient, group_name: str) -> str | None:
    """Return the OpenCTI IntrusionSet STIX ID for a group name,
    or None if not found."""
    try:
        results = client.intrusion_set.list(search=group_name, first=5)
        for r in results:
            if r.get("name", "").lower() == group_name.lower():
                return r["id"]
    except Exception:
        logger.exception("OpenCTI APT resolve failed for group %s", group_name)
    return None


def resolve_groups(
    client: OpenCTIApiClient, group_names: list[str]
) -> tuple[dict[str, str], list[str]]:
    """
    Resolve a list of group names.
    Returns:
        resolved   — {group_name: stix_id} for groups found in OpenCTI
        unresolved — list of names that had no match
    """
    resolved: dict[str, str] = {}
    unresolved: list[str] = []
    for name in group_names:
        stix_id = resolve_group(client, name)
        if stix_id:
            resolved[name] = stix_id
        else:
            unresolved.append(name)
    return resolved, unresolved
