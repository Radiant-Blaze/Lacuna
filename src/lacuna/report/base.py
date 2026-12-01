import os
import tempfile
from pathlib import Path
from typing import Protocol

from lacuna.errors import UsageError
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
    """Render reports atomically, refusing output locations inside a bundle."""
    bundle = bundle_root.resolve(strict=True)
    out = out_dir.resolve()
    try:
        out.relative_to(bundle)
    except ValueError:
        pass
    else:
        raise UsageError("output directory must not be inside the bundle")

    if out_dir.is_symlink():
        raise UsageError("output directory must not be a symlink")
    out_dir.mkdir(parents=True, exist_ok=True)
    if out_dir.is_symlink():
        raise UsageError("output directory must not be a symlink")

    from lacuna.report.html import HtmlReportWriter
    from lacuna.report.json_report import JsonReportWriter
    from lacuna.report.markdown import MarkdownReportWriter

    writers: dict[str, tuple[ReportWriter, str]] = {
        "json": (JsonReportWriter(), "report.json"),
        "md": (MarkdownReportWriter(), "report.md"),
        "html": (HtmlReportWriter(), "report.html"),
    }
    staged: dict[str, tuple[Path, str]] = {}
    for format_name in formats:
        if format_name not in writers:
            raise UsageError(f"unsupported report format: {format_name}")
        writer, filename = writers[format_name]
        target = out_dir / filename
        if (target.exists() or target.is_symlink()) and (
            target.is_symlink() or not target.is_file()
        ):
            raise UsageError(f"report target is not a regular file: {target}")
        staged[format_name] = (target, writer.render(report))

    result: dict[str, Path] = {}
    temp_paths: list[Path] = []
    staged_paths: dict[str, Path] = {}
    try:
        for format_name in formats:
            target, content = staged[format_name]
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="\n",
                prefix=f".{target.name}.",
                suffix=".tmp",
                dir=out_dir,
                delete=False,
            ) as stream:
                temp = Path(stream.name)
                temp_paths.append(temp)
                staged_paths[format_name] = temp
                stream.write(content)
        for format_name in formats:
            target, _ = staged[format_name]
            temp = staged_paths[format_name]
            os.replace(temp, target)
            result[format_name] = target
    finally:
        for temp in temp_paths:
            if temp.exists():
                temp.unlink()
    return result
