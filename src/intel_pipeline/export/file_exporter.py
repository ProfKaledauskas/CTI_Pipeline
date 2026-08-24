"""Write STIX bundles to disk — works with no OpenCTI, and the JSON files
load into OpenCTI/MISP/Sentinel/Splunk directly."""

import logging
from pathlib import Path

import stix2

from .base import ExportResult

logger = logging.getLogger(__name__)


class FileExporter:
    def __init__(self, out_dir: Path) -> None:
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)

    def export(self, bundle: stix2.Bundle, article_id: int) -> ExportResult:
        path = self.out_dir / f"article_{article_id}.json"
        try:
            path.write_text(bundle.serialize(pretty=True), encoding="utf-8")
        except Exception as exc:
            logger.exception("Bundle write failed for article %s", article_id)
            return ExportResult(status="error", error=str(exc))
        report = next(
            (o.id for o in bundle.objects if o.type == "report"), None
        )
        return ExportResult(status="pushed", report_id=report)

    def close(self) -> None:
        pass
