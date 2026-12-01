from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from lacuna.errors import AnalysisError
from lacuna.model.report import AnalysisReport
from lacuna.security.text import excerpt
from lacuna.util.time import format_utc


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
            format_utc=format_utc,
            excerpt=excerpt,
        )
