import logging

from pycti import OpenCTIApiClient

logger = logging.getLogger(__name__)


def find_existing_reference(client: OpenCTIApiClient, url: str) -> str | None:
    """Return the OpenCTI ExternalReference ID if one with this URL
    already exists, else None."""
    try:
        results = client.external_reference.list(search=url, first=5)
        for r in results:
            if r.get("url") == url:
                return r["id"]
    except Exception:
        logger.exception("OpenCTI dedup check failed for URL %s", url)
    return None
