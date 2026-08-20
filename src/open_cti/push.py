import json
import logging

import psycopg

from .apt_resolver import resolve_groups
from .client import get_opencti_client
from .dedup import find_existing_reference

logger = logging.getLogger(__name__)


def push_article(article: dict) -> dict:
    """
    Push a single article to OpenCTI by attaching an ExternalReference
    to each resolved IntrusionSet (APT group).

    Returns a result dict with keys: status, ref_id, error, unresolved_groups
    """
    client = get_opencti_client()
    url = article.get("url", "")

    # 1. Dedup — skip if this URL is already an ExternalReference in OpenCTI
    existing_id = find_existing_reference(client, url)
    if existing_id:
        logger.info(
            "Article URL already in OpenCTI as ExternalReference %s"
            " — skipping",
            existing_id,
        )
        return {
            "status": "duplicate",
            "ref_id": existing_id,
            "error": None,
            "unresolved_groups": [],
        }

    # 2. Resolve APT groups → OpenCTI IntrusionSet STIX IDs
    categories = article.get("categories") or {}
    group_names = categories.get("groups") or []
    resolved, unresolved = resolve_groups(client, group_names)

    if unresolved:
        logger.warning(
            "Unresolved groups for article %s: %s",
            article.get("id"),
            unresolved,
        )

    # 3. Create the ExternalReference object once
    try:
        ext_ref = client.external_reference.create(
            source_name=article.get("source_name") or url,
            url=url,
            description=article.get("title") or "",
        )
        ref_id = ext_ref["id"]
    except Exception as exc:
        logger.exception(
            "Failed to create ExternalReference for article %s",
            article.get("id"),
        )
        return {
            "status": "error",
            "ref_id": None,
            "error": str(exc),
            "unresolved_groups": unresolved,
        }

    # 4. Attach the ExternalReference to each resolved IntrusionSet
    attach_errors = []
    for group_name, stix_id in resolved.items():
        try:
            client.intrusion_set.add_external_reference(
                id=stix_id,
                external_reference_id=ref_id,
            )
            logger.info(
                "Attached ref %s to IntrusionSet %s (%s)",
                ref_id,
                stix_id,
                group_name,
            )
        except Exception as exc:
            logger.exception(
                "Failed to attach ref to IntrusionSet %s (%s)",
                stix_id,
                group_name,
            )
            attach_errors.append(f"{group_name}: {exc}")

    if attach_errors:
        error_str = "; ".join(attach_errors)
        return {
            "status": "error",
            "ref_id": ref_id,
            "error": error_str,
            "unresolved_groups": unresolved,
        }

    status = "pending" if unresolved else "pushed"
    return {
        "status": status,
        "ref_id": ref_id,
        "error": None,
        "unresolved_groups": unresolved,
    }


def write_result(
    conn: psycopg.Connection, article_id: int, result: dict
) -> None:
    """Write the push result back to the articles table."""
    unresolved = result.get("unresolved_groups") or []
    error_val = result.get("error")
    if unresolved and not error_val:
        error_val = json.dumps(unresolved)

    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE articles
            SET opencti_status    = %s,
                opencti_report_id = %s,
                opencti_error     = %s
            WHERE id = %s
            """,
            (result["status"], result.get("ref_id"), error_val, article_id),
        )
    conn.commit()
