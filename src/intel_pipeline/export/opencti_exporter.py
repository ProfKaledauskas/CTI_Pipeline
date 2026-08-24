"""OpenCTI export target — SKELETON to fill in once an OpenCTI instance is
available. Bundles already carry deterministic pycti IDs, so OpenCTI dedups
on re-ingest. Until then use FileExporter (INTEL_STIX_EXPORT_MODE=file).
"""

import logging

import stix2

from ..config import OPENCTI_TOKEN, OPENCTI_URL
from .base import ExportResult

logger = logging.getLogger(__name__)


class OpenCtiExporter:
    def __init__(self) -> None:
        self.configured = bool(OPENCTI_URL and OPENCTI_TOKEN)
        self._client = None

    def _client_lazy(self):
        if self._client is None:
            from pycti import OpenCTIApiClient

            self._client = OpenCTIApiClient(OPENCTI_URL, OPENCTI_TOKEN)
        return self._client

    def export(self, bundle: stix2.Bundle, article_id: int) -> ExportResult:
        if not self.configured:
            return ExportResult(
                status="error",
                error="OpenCTI not configured (OPENCTI_URL / OPENCTI_TOKEN)",
            )

        # ------------------------------------------------------------------
        # TODO(opencti): wire this up when the OpenCTI instance exists. The
        # standard bundle-import path is:
        #
        #   client = self._client_lazy()
        #   client.stix2.import_bundle_from_json(
        #       bundle.serialize(), update=True
        #   )
        #
        # For a long-running connector prefer OpenCTIConnectorHelper and its
        # work queue: helper.send_stix2_bundle(bundle.serialize()).
        # On success return ExportResult("pushed", report_id=<report id>);
        # a URL already present in OpenCTI comes back as "duplicate".
        # ------------------------------------------------------------------
        report_id = next(
            (o.id for o in bundle.objects if o.type == "report"), None
        )
        logger.warning(
            "OpenCTI push not implemented yet; would push article %s",
            article_id,
        )
        return ExportResult(
            status="error",
            report_id=report_id,
            error="OpenCTI push not implemented",
        )

    def close(self) -> None:
        self._client = None
