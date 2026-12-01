import json
import os
from dataclasses import replace
from datetime import UTC, datetime
from html.parser import HTMLParser

import pytest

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
from lacuna.report.base import write_reports
from lacuna.report.html import HtmlReportWriter
from lacuna.report.json_report import JsonReportWriter
from lacuna.report.markdown import MarkdownReportWriter, _cell, _text


class _HTMLAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.hrefs: list[str] = []
        self.tags: list[str] = []
        self.event_attributes: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag.casefold())
        for name, value in attrs:
            if name == "id" and value is not None:
                self.ids.add(value)
            if name == "href" and value is not None:
                self.hrefs.append(value)
            if name.casefold().startswith("on"):
                self.event_attributes.append(name)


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
    assert "Finding IDs" in rendered
    assert "LAC-EV-001:test" in rendered


def test_html_is_autoescaped_and_csp_present() -> None:
    rendered = HtmlReportWriter().render(_report())
    assert 'http-equiv="Content-Security-Policy"' in rendered
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered
    assert 'aria-label="Report sections"' in rendered
    assert 'href="#source-evtx-security"' in rendered
    assert 'href="#finding-LAC-EV-001:test"' in rendered


def test_markdown_dynamic_text_cannot_create_links() -> None:
    hostile = "[click](https://example.invalid) LAC-EV-001:test"
    assert "[click]" not in _text(hostile)
    assert "\\(" in _cell(hostile)
    assert "\\[" in _cell(hostile)
    assert "LAC-EV-001:test" in _cell(hostile)


def test_markdown_dynamic_text_cannot_create_bare_autolinks() -> None:
    from html import unescape

    hostile = "https://example.invalid/path www.example.invalid user@example.invalid"
    rendered = _cell(hostile)
    assert "https://" not in rendered
    assert "www." not in rendered
    assert "user@example.invalid" not in rendered
    assert unescape(rendered) == hostile


def test_report_writer_does_not_follow_preexisting_staging_hardlink(tmp_path) -> None:
    out_dir = tmp_path / "out"
    bundle_root = tmp_path / "bundle"
    out_dir.mkdir()
    bundle_root.mkdir()
    canary = tmp_path / "canary.txt"
    canary.write_text("unchanged", encoding="utf-8")
    staging = out_dir / f"report.json.tmp.{os.getpid()}"
    try:
        os.link(canary, staging)
    except OSError as exc:
        pytest.skip(f"hard links unavailable: {exc}")

    write_reports(_report(), out_dir, ("json",), bundle_root=bundle_root)

    assert canary.read_text(encoding="utf-8") == "unchanged"
    assert (out_dir / "report.json").is_file()


def test_html_navigation_targets_only_existing_report_elements() -> None:
    report = _report()
    first = report.findings[0]
    second = replace(first, instance_id="LAC-EV-002:" + "a" * 12)
    expectation = report.expectations[0]
    coverage = report.coverage[0]
    report = replace(
        report,
        findings=(first, second),
        expectations=(
            replace(expectation, finding_instance_ids=(first.instance_id, second.instance_id)),
            replace(expectation, id="EXP-SECOND", finding_instance_ids=(first.instance_id,)),
        ),
        coverage=(replace(coverage, limits=(first.instance_id, second.instance_id, "missing")),),
    )
    parser = _HTMLAuditParser()
    parser.feed(HtmlReportWriter().render(report))
    assert all(
        href.startswith("#") and href[1:] in parser.ids
        for href in parser.hrefs
    )
    assert parser.hrefs.count("#source-evtx-security") == 2
    assert parser.hrefs.count(f"#finding-{first.instance_id}") >= 3
    assert "#finding-missing" not in parser.hrefs


def test_html_empty_and_missing_references_do_not_create_broken_links() -> None:
    report = _report()
    empty = replace(
        report,
        sources=(),
        findings=(),
        summary=replace(
            report.summary,
            sources_total=0,
            sources_by_state={},
            findings_total=0,
            findings_by_severity={},
        ),
        expectations=(
            replace(report.expectations[0], finding_instance_ids=("missing-finding",)),
        ),
        coverage=(replace(report.coverage[0], limits=("missing-finding",)),),
    )
    rendered = HtmlReportWriter().render(empty)
    parser = _HTMLAuditParser()
    parser.feed(rendered)
    assert all(href.startswith("#") and href[1:] in parser.ids for href in parser.hrefs)
    assert "#source-evtx-security" not in parser.hrefs
    assert "#finding-missing-finding" not in parser.hrefs
    assert "missing-finding" in rendered


def test_html_missing_evidence_source_is_not_linked() -> None:
    report = _report()
    report = replace(report, sources=())
    rendered = HtmlReportWriter().render(report)
    parser = _HTMLAuditParser()
    parser.feed(rendered)
    assert "#source-evtx-security" not in parser.hrefs
    assert "evtx-security" in rendered
    assert all(href.startswith("#") and href[1:] in parser.ids for href in parser.hrefs)


def test_report_writers_safely_bound_hostile_unicode_evidence() -> None:
    hostile = (
        '<script>alert(1)</script><img src=x onerror="x"> '
        "[click](javascript:alert(1)) **bold** "
        "\x1b[31mred\x1b[0m\x00\u202e\u0301🚀\ud800"
        + "x" * 5000
    )
    report = _report()
    finding = replace(
        report.findings[0],
        summary=hostile,
        evidence=(
            replace(report.findings[0].evidence[0], excerpt=hostile, label=hostile),
        ),
    )
    report = replace(report, findings=(finding,))

    html = HtmlReportWriter().render(report)
    parser = _HTMLAuditParser()
    parser.feed(html)
    assert "script" not in parser.tags
    assert not parser.event_attributes
    assert all(href.startswith("#") and href[1:] in parser.ids for href in parser.hrefs)
    assert "\x1b" not in html and "\x00" not in html and "\u202e" in html
    assert "\ud800" not in html
    assert "🚀" in html and "\u0301" in html
    assert "x" * 301 not in html
    assert 'http-equiv="Content-Security-Policy"' in html

    markdown = MarkdownReportWriter().render(report)
    assert "\x1b" not in markdown and "\x00" not in markdown and "\u202e" in markdown
    assert "\ud800" not in markdown
    assert "[click]" not in markdown
    assert "**bold**" not in markdown
    rendered_cell = _cell(hostile)
    assert len(rendered_cell) < 1500
    assert "x" * 301 not in rendered_cell

    document = json.loads(JsonReportWriter().render(report))
    assert document["schema"] == "lacuna.report/1"
    excerpt = document["findings"][0]["evidence"][0]["excerpt"]
    assert len(excerpt) <= 300
    assert "<script>" in excerpt
    assert "\x1b" not in excerpt and "\x00" not in excerpt and "\u202e" in excerpt
    assert "\ud800" not in excerpt


def test_html_malformed_identifiers_remain_text_not_navigation_targets() -> None:
    report = _report()
    malicious_source_id = 'bad id" onclick="alert(1)'
    malicious_finding_id = 'bad id" onmouseover="alert(1)'
    source = replace(report.sources[0], source_id=malicious_source_id)
    finding = replace(
        report.findings[0],
        instance_id=malicious_finding_id,
        evidence=(
            replace(report.findings[0].evidence[0], source_id=malicious_source_id),
        ),
    )
    report = replace(report, sources=(source,), findings=(finding,))
    rendered = HtmlReportWriter().render(report)
    parser = _HTMLAuditParser()
    parser.feed(rendered)
    assert not parser.event_attributes
    assert f"#source-{malicious_source_id}" not in parser.hrefs
    assert f"#finding-{malicious_finding_id}" not in parser.hrefs
    assert f"source-{malicious_source_id}" not in parser.ids
    assert f"finding-{malicious_finding_id}" not in parser.ids
    assert all(href.startswith("#") and href[1:] in parser.ids for href in parser.hrefs)
    document = json.loads(JsonReportWriter().render(report))
    assert document["findings"][0]["instance_id"] == malicious_finding_id
    assert document["findings"][0]["evidence"][0]["source_id"] == malicious_source_id
