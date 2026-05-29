import logging
from functools import lru_cache

from pycti import OpenCTIApiClient

from intel_pipeline.config import OPENCTI_URL, OPENCTI_TOKEN

logger = logging.getLogger(__name__)

@lru_cache(maxsize=1)
def get_opencti_client() -> OpenCTIApiClient:
    if not OPENCTI_URL or not OPENCTI_TOKEN:
        raise RuntimeError("OpenCTI URL and token must be set in .env")
    
    logger.info("Connecting to OpenCTI at %s", OPENCTI_URL)
    return OpenCTIApiClient(OPENCTI_URL, OPENCTI_TOKEN)