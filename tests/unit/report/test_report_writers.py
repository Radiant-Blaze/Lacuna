from datetime import UTC, datetime

from lacuna.model.events import TimeWindow
from lacuna.model.findings import (
    Confidence,
    EvidenceRef,
    Finding,
    FindingCategory,
    Severity,
)
from lacuna.model.report import (
    AnalysisReport,
    CoverageItem,
    ExpectationResult,
    ReportSummary,
    SourceAssessment,
)
from lacuna.report.html import HtmlReportWriter
from lacuna.report.json_report import JsonReportWriter
from lacuna.report.markdown import MarkdownReportWriter


def _report() -> AnalysisReport:
    finding = Finding(
        finding_id="LAC-EV-001",
        title="Security or system event log was cleared",
        category=FindingCategory.INTEGRITY,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        summary="A synthetic clear was observed.",
        why_it_matters="The affected interval cannot be interpreted safely.",
        evidence=(
            EvidenceRef(
                "event",
                "evtx-security",
                "record-1",
                datetime(2026, 11, 30, 2, 11, tzinfo=UTC),
                "Security 1102",
                "<script>alert('x')</script>",
            ),
        ),
        facts={"channel": "Security"},
        alternatives=("Authorized maintenance.",),
        recommendations=("Collect another source.",),
        attack=("T1070.001",),
        references=("https://example.invalid/",),
        affected_sources=("evtx-security",),
        affected_capabilities=("log_integrity",),
        trust_effect=None,
        dedupe_key="Security:clear:2026-11-30T02:11:00Z",
        instance_id="LAC-EV-001:test",
        earliest_evidence_utc=datetime(2026, 11, 30, 2, 11, tzinfo=UTC),
    )
    return AnalysisReport(
        schema="lacuna.report/1",
        tool_name="lacuna",
        tool_version="0.1.0",
        generated_utc=datetime(2026, 11, 30, 12, 0, tzinfo=UTC),
        bundle_id="synthetic",
        manifest_sha256="0" * 64,
        bundle_verified=True,
        window=TimeWindow(
            datetime(2026, 11, 23, 0, 0, tzinfo=UTC),
            datetime(2026, 11, 30, 0, 0, tzinfo=UTC),
            True,
        ),
        host={"name": "<script>host</script>"},
        summary=ReportSummary(
            sources_total=1,
            sources_by_state={
                "trusted": 0,
                "degraded": 0,
                "suppressed": 1,
                "unavailable": 0,
            },
            findings_total=1,
            findings_by_severity={
                "critical": 1,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
            },
            blind_capabilities=("log_integrity",),
            top_judgments=("critical: A synthetic clear was observed.",),
        ),
        sources=(
            SourceAssessment(
                "evtx-security",
                "evtx_xml",
                "Security",
                "suppressed",
                ("clear_event:1102",),
                1,
                datetime(2026, 11, 23, 0, 0, tzinfo=UTC),
                datetime(2026, 11, 30, 0, 0, tzinfo=UTC),
                0,
            ),
        ),
        findings=(finding,),
        expectations=(
            ExpectationResult(
                "EXP-TEST",
                "Synthetic expectation",
                "unsatisfied",
                "missing evidence",
                "one event",
                "zero",
                ("LAC-EV-001:test",),
            ),
        ),
        coverage=(
            CoverageItem(
                "log_integrity",
                "blind",
                ("evtx-security",),
                ("LAC-EV-001:test",),
                ("T1070.001",),
            ),
        ),
        method={
            "catalog_version": "1",
            "catalog_sha256": "1" * 64,
            "options": {},
            "limits": {},
            "limitations": ("Synthetic test.",),
        },
        warnings=(),
    )


def test_json_sorted_keys_and_required_finding_fields() -> None:
    rendered = JsonReportWriter().render(_report())
    assert '"schema": "lacuna.report/1"' in rendered
    assert '"instance_id": "LAC-EV-001:test"' in rendered
    assert rendered.endswith("\n")


def test_markdown_escapes_table_and_has_no_raw_html() -> None:
    rendered = MarkdownReportWriter().render(_report())
    assert "## Findings" in rendered
    assert "<script>" not in rendered
    assert "&lt;" in rendered


def test_html_is_autoescaped_and_csp_present() -> None:
    rendered = HtmlReportWriter().render(_report())
    assert 'http-equiv="Content-Security-Policy"' in rendered
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered
