import re
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from lacuna.errors import AnalysisError
from lacuna.model.report import AnalysisReport
from lacuna.security.text import excerpt
from lacuna.util.time import format_utc

_SAFE_ANCHOR = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}\Z")


def _safe_html_text(value: object) -> object:
    return excerpt(value, 300) if isinstance(value, str) else value


class HtmlReportWriter:
    format = "html"

    def render(self, report: AnalysisReport) -> str:
        for finding in report.findings:
            if not finding.evidence:
                raise AnalysisError(f"finding has no evidence: {finding.instance_id}")

        template_dir = Path(__file__).resolve().parent / "templates"
        environment = Environment(
            loader=FileSystemLoader(str(template_dir)),
            autoescape=select_autoescape(enabled_extensions=("j2",)),
            finalize=_safe_html_text,
        )
        template = environment.get_template("report.html.j2")
        host_name = excerpt(str(report.host.get("name") or "unknown"), 200)
        window_text = (
            f"{format_utc(report.window.start_utc)} .. "
            f"{format_utc(report.window.end_utc)} (explicit)"
            if report.window.explicit
            and report.window.start_utc is not None
            and report.window.end_utc is not None
            else "indeterminate"
        )
        findings_by_severity = {
            severity: report.summary.findings_by_severity.get(severity, 0)
            for severity in ("critical", "high", "medium", "low", "info")
        }
        sources_by_state = {
            state: report.summary.sources_by_state.get(state, 0)
            for state in ("trusted", "degraded", "suppressed", "unavailable")
        }
        return template.render(
            report=report,
            host_name=host_name,
            window_text=window_text,
            findings_by_severity=findings_by_severity,
            sources_by_state=sources_by_state,
            source_ids={
                source.source_id
                for source in report.sources
                if _SAFE_ANCHOR.fullmatch(source.source_id)
            },
            finding_ids={
                finding.instance_id
                for finding in report.findings
                if _SAFE_ANCHOR.fullmatch(finding.instance_id)
            },
            format_utc=format_utc,
            excerpt=excerpt,
        )
