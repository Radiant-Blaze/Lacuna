import re

from lacuna.model.report import AnalysisReport
from lacuna.security.text import excerpt
from lacuna.util.time import format_utc

_SCHEME = re.compile(r"(?i)\b(https?|ftp|mailto|javascript|data|vbscript|file):")
_WWW = re.compile(r"(?i)\bwww\.")
_EMAIL = re.compile(r"(?i)\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")


def _neutralize_autolinks(value: str) -> str:
    value = _SCHEME.sub(r"\1&#58;", value)
    value = _WWW.sub("www&#46;", value)
    return _EMAIL.sub(lambda match: match.group().replace("@", "&#64;"), value)


def _text(value: object, limit: int = 300) -> str:
    text = excerpt(str(value), limit).replace("<", "&lt;").replace(">", "&gt;")
    for char in ("\\", "[", "]", "(", ")", "*", "_", "#", "`"):
        text = text.replace(char, "\\" + char)
    return _neutralize_autolinks(text)


def _cell(value: object) -> str:
    text = excerpt(str(value), 300)
    for char in ("\\", "[", "]", "(", ")", "*", "_", "#"):
        text = text.replace(char, "\\" + char)
    text = text.replace("|", "\\|").replace("`", "\\`")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("\r", " ").replace("\n", " ")
    return _neutralize_autolinks(text)


class MarkdownReportWriter:
    format = "md"

    def render(self, report: AnalysisReport) -> str:
        host_name = str(report.host.get("name") or "unknown")
        lines = [
            f"# Lacuna evidence trust assessment — {_text(host_name, 200)}",
            "",
            "## Contents",
            "",
            "- [Bundle metadata](#bundle-metadata)",
            "- [Summary](#summary)",
            "- [Findings](#findings)",
            "- [Source inventory](#source-inventory)",
            "- [Expectations](#expectations)",
            "- [Coverage](#coverage)",
            "- [Method and limitations](#method-and-limitations)",
            "- [Reproduction](#reproduction)",
            "",
            "## Bundle metadata",
            f"- Bundle ID: {_cell(report.bundle_id)}",
            f"- Manifest SHA-256: {_cell(report.manifest_sha256)}",
        ]
        if report.window.explicit and report.window.start_utc and report.window.end_utc:
            lines.append(
                f"- Window: {format_utc(report.window.start_utc)} .. "
                f"{format_utc(report.window.end_utc)} (explicit)"
            )
        else:
            lines.append("- Window: indeterminate")
        lines.append(f"- Verified: {'yes' if report.bundle_verified else 'no'}")

        lines.extend(["", "## Summary"])
        states = report.summary.sources_by_state
        lines.append(
            "- Source states: "
            + ", ".join(
                f"{state} {states.get(state, 0)}"
                for state in ("trusted", "degraded", "suppressed", "unavailable")
            )
        )
        counts = report.summary.findings_by_severity
        lines.append(
            "- Findings: "
            + ", ".join(
                f"{severity} {counts.get(severity, 0)}"
                for severity in ("critical", "high", "medium", "low", "info")
            )
        )
        if report.summary.top_judgments:
            lines.append("- Top judgments:")
            for judgment in report.summary.top_judgments:
                lines.append(f"  - {_text(judgment, 200)}")
        else:
            lines.append("- No trust findings were produced.")
            lines.append("- This report does not establish that the host is clean.")
        if report.summary.blind_capabilities:
            lines.append(
                "- Blind capabilities: "
                + ", ".join(_cell(value) for value in report.summary.blind_capabilities)
            )

        lines.extend(["", "## Findings"])
        if not report.findings:
            lines.append("No trust findings were produced.")
        for finding in report.findings:
            if not finding.evidence:
                from lacuna.errors import AnalysisError

                raise AnalysisError(f"finding has no evidence: {finding.instance_id}")
            lines.extend(
                [
                    f"### {_cell(finding.instance_id)} — {_cell(finding.title)}",
                    f"- Severity: {_cell(finding.severity.value)}",
                    f"- Confidence: {_cell(finding.confidence.value)}",
                    f"- Summary: {_cell(finding.summary)}",
                    f"- Why it matters: {_cell(finding.why_it_matters)}",
                    "",
                    "| Kind | Source | Reference | Time | Label | Excerpt |",
                    "|---|---|---|---|---|---|",
                ]
            )
            for ref in finding.evidence:
                time = format_utc(ref.timestamp_utc) if ref.timestamp_utc else ""
                lines.append(
                    "| "
                    + " | ".join(
                        _cell(value)
                        for value in (
                            ref.kind,
                            ref.source_id or "",
                            ref.ref,
                            time,
                            ref.label,
                            ref.excerpt or "",
                        )
                    )
                    + " |"
                )
            lines.append("")
            lines.append("Alternatives:")
            for alternative in finding.alternatives:
                lines.append(f"- {_cell(alternative)}")
            lines.append("")
            lines.append("Recommendations:")
            for recommendation in finding.recommendations:
                lines.append(f"- {_cell(recommendation)}")
            if finding.attack:
                lines.append(f"- ATT&CK: {', '.join(_cell(value) for value in finding.attack)}")
            lines.append("")

        lines.extend(
            [
                "## Source inventory",
                "",
                "| Source | Kind | Channel | State | Reasons | Events "
                "| First | Last | Parse errors |",
                "|---|---|---|---|---|---:|---|---|---:|",
            ]
        )
        for source in report.sources:
            lines.append(
                "| "
                + " | ".join(
                    _cell(value)
                    for value in (
                        source.source_id,
                        source.kind,
                        source.channel or "",
                        source.state,
                        "; ".join(source.reasons),
                        source.events,
                        format_utc(source.first_utc) if source.first_utc else "",
                        format_utc(source.last_utc) if source.last_utc else "",
                        source.parse_errors,
                    )
                )
                + " |"
            )

        lines.extend(
            [
                "",
                "## Expectations",
                "",
                "| ID | Status | Expected | Found | Reason | Finding IDs |",
                "|---|---|---|---|---|---|",
            ]
        )
        for result in report.expectations:
            lines.append(
                "| "
                + " | ".join(
                    _cell(value)
                    for value in (
                        result.id,
                        result.status,
                        result.expected,
                        result.found,
                        result.reason,
                        "; ".join(result.finding_instance_ids),
                    )
                )
                + " |"
            )

        lines.extend(
            [
                "",
                "## Coverage",
                "",
                "| Capability | State | Sources | Limits |",
                "|---|---|---|---|",
            ]
        )
        for item in report.coverage:
            lines.append(
                "| "
                + " | ".join(
                    _cell(value)
                    for value in (
                        item.capability,
                        item.state,
                        "; ".join(item.sources),
                        "; ".join(item.limits),
                    )
                )
                + " |"
            )

        lines.extend(["", "## Method and limitations"])
        lines.append(f"- Tool: lacuna {_cell(report.tool_version)}")
        lines.append(
            f"- Catalog: {_cell(report.method.get('catalog_version', ''))} "
            f"(SHA-256 {_cell(report.method.get('catalog_sha256', ''))})"
        )
        limits = report.method.get("limits")
        if isinstance(limits, dict):
            lines.append(
                "- Limits: "
                + "; ".join(f"{_cell(key)}={_cell(value)}" for key, value in sorted(limits.items()))
            )
        for limitation in report.method.get("limitations", ()):
            lines.append(f"- {_cell(limitation)}")
        lines.extend(
            [
                "",
                "## Reproduction",
                "",
                "```bash",
                f"lacuna analyze <bundle> -o out --now {format_utc(report.generated_utc)}",
                "```",
                "",
            ]
        )
        return "\n".join(lines)
