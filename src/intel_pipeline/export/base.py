"""Exporter interface + result type shared by every export target."""

from dataclasses import dataclass
from typing import Protocol

import stix2


@dataclass
class ExportResult:
    # status is written to articles.opencti_status:
    #   pushed | duplicate | error   (also 'skipped' for empty, not persisted)
    status: str
    report_id: str | None = None
    error: str | None = None


class Exporter(Protocol):
    """A destination for a STIX bundle (file, OpenCTI, MISP, ...)."""

    def export(
        self, bundle: stix2.Bundle, article_id: int
    ) -> ExportResult: ...

    def close(self) -> None: ...
