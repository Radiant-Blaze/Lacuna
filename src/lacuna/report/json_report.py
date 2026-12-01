import json
from collections.abc import Mapping
from typing import Any

from lacuna.errors import AnalysisError
from lacuna.model.report import AnalysisReport
from lacuna.security.text import excerpt
from lacuna.util.time import format_utc


def _text(value: Any, limit: int = 300) -> str:
    return excerpt(str(value), limit)


def _mapping(values: Mapping[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in sorted(values, key=str):
        value = values[key]
        if isinstance(value, str):
            result[str(key)] = _text(value)
        elif isinstance(value, Mapping):
            result[str(key)] = _mapping(value)
        elif isinstance(value, (list, tuple)):
            result[str(key)] = [_text(item) if isinstance(item, str) else item for item in value]
        else:
            result[str(key)] = value
    return result


class JsonReportWriter:
    format = "json"

    def render(self, report: AnalysisReport) -> str:
        findings: list[dict[str, Any]] = []
        for finding in report.findings:
            if not finding.evidence:
                raise AnalysisError(f"finding has no evidence: {finding.instance_id}")
            evidence = []
            for ref in finding.evidence:
                evidence.append(
                    {
                        "kind": _text(ref.kind),
                        "source_id": _text(ref.source_id) if ref.source_id is not None else None,
                        "ref": _text(ref.ref),
                        "timestamp_utc": (
                            format_utc(ref.timestamp_utc) if ref.timestamp_utc is not None else None
                        ),
                        "label": _text(ref.label),
                        "excerpt": _text(ref.excerpt) if ref.excerpt is not None else None,
                    }
                )
            findings.append(
                {
                    "instance_id": finding.instance_id,
                    "finding_id": finding.finding_id,
                    "title": _text(finding.title),
                    "category": finding.category.value,
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value,
                    "summary": _text(finding.summary),
                    "why_it_matters": _text(finding.why_it_matters),
                    "evidence": evidence,
                    "facts": {
                        str(key): _text(value)
                        for key, value in sorted(
                            finding.facts.items(), key=lambda item: str(item[0])
                        )
                    },
                    "alternatives": [_text(value) for value in finding.alternatives],
                    "recommendations": [_text(value) for value in finding.recommendations],
                    "attack": list(finding.attack),
                    "references": list(finding.references),
                    "affected_sources": list(finding.affected_sources),
                    "affected_capabilities": list(finding.affected_capabilities),
                    "trust_effect": (
                        finding.trust_effect.value if finding.trust_effect is not None else None
                    ),
                    "dedupe_key": _text(finding.dedupe_key),
                    "earliest_evidence_utc": (
                        format_utc(finding.earliest_evidence_utc)
                        if finding.earliest_evidence_utc is not None
                        else None
                    ),
                }
            )

        sources_by_state = {
            state: report.summary.sources_by_state.get(state, 0)
            for state in ("trusted", "degraded", "suppressed", "unavailable")
        }
        findings_by_severity = {
            state: report.summary.findings_by_severity.get(state, 0)
            for state in ("critical", "high", "medium", "low", "info")
        }
        document: dict[str, Any] = {
            "schema": "lacuna.report/1",
            "tool": {"name": report.tool_name, "version": report.tool_version},
            "generated_utc": format_utc(report.generated_utc),
            "bundle": {
                "id": _text(report.bundle_id),
                "manifest_sha256": _text(report.manifest_sha256),
                "verified": report.bundle_verified,
                "window": {
                    "start_utc": (
                        format_utc(report.window.start_utc)
                        if report.window.start_utc is not None
                        else None
                    ),
                    "end_utc": (
                        format_utc(report.window.end_utc)
                        if report.window.end_utc is not None
                        else None
                    ),
                    "explicit": report.window.explicit,
                },
                "host": _mapping(report.host),
            },
            "summary": {
                "sources_total": report.summary.sources_total,
                "sources_by_state": sources_by_state,
                "findings_total": report.summary.findings_total,
                "findings_by_severity": findings_by_severity,
                "blind_capabilities": list(report.summary.blind_capabilities),
                "top_judgments": (
                    [_text(judgment) for judgment in report.summary.top_judgments]
                    if report.summary.top_judgments
                    else [
                        "No evidence-trust findings were produced. "
                        "This report does not establish that the host is clean."
                    ]
                ),
            },
            "sources": [
                {
                    "source_id": source.source_id,
                    "kind": source.kind,
                    "channel": source.channel,
                    "state": source.state,
                    "reasons": list(source.reasons),
                    "events": source.events,
                    "first_utc": (
                        format_utc(source.first_utc) if source.first_utc is not None else None
                    ),
                    "last_utc": (
                        format_utc(source.last_utc) if source.last_utc is not None else None
                    ),
                    "parse_errors": source.parse_errors,
                }
                for source in report.sources
            ],
            "findings": findings,
            "expectations": [
                {
                    "id": result.id,
                    "title": _text(result.title),
                    "status": result.status,
                    "reason": _text(result.reason),
                    "expected": _text(result.expected),
                    "found": _text(result.found),
                    "finding_instance_ids": list(result.finding_instance_ids),
                }
                for result in report.expectations
            ],
            "coverage": [
                {
                    "capability": item.capability,
                    "state": item.state,
                    "sources": list(item.sources),
                    "limits": list(item.limits),
                    "techniques": list(item.techniques),
                }
                for item in report.coverage
            ],
            "method": _mapping(report.method),
            "warnings": [_text(warning) for warning in report.warnings],
        }
        return (
            json.dumps(
                document,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
                allow_nan=False,
            )
            + "\n"
        )
