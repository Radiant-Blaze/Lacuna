from pathlib import Path
from typing import Protocol

from lacuna.model.report import AnalysisReport


class ReportWriter(Protocol):
    format: str

    def render(self, report: AnalysisReport) -> str: ...


def write_reports(
    report: AnalysisReport,
    out_dir: Path,
    formats: tuple[str, ...],
    *,
    bundle_root: Path,
) -> dict[str, Path]:
    raise NotImplementedError("report writers are implemented by A3")
