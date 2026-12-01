from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fixtures.builders import AuditRow, BundleBuilder, make_event

from lacuna.analyze.base import AnalysisOptions
from lacuna.analyze.engine import analyze_bundle
from lacuna.errors import BundleError
from lacuna.ingest.orchestrator import ingest_bundle
from lacuna.model.bundle import load_bundle
from lacuna.report.json_report import JsonReportWriter
from lacuna.security.limits import Limits

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
START = datetime(2026, 11, 29, 0, 0, tzinfo=UTC)


def _build_multi_source_bundle(root: Path) -> Path:
    builder = BundleBuilder(root, window=(START, START + timedelta(days=1)))
    builder.add_evtx(
        "evtx-security",
        "Security",
        [
            make_event(START + timedelta(hours=2), 4624, "Security", record_id=2),
            make_event(START + timedelta(hours=4), 4688, "Security", record_id=4),
        ],
    )
    builder.add_evtx(
        "evtx-system",
        "System",
        [
            make_event(START + timedelta(hours=1), 7036, "System", record_id=1),
            make_event(START + timedelta(hours=3), 7045, "System", record_id=3),
        ],
    )
    builder.add_raw_source(
        "evtx-malformed",
        "evtx_xml",
        "sources/evtx-malformed.xml",
        b"<Events><Event>",
        channel="Application",
    )
    return builder.write()


def _build_limited_absence_bundle(root: Path, *, limited: bool) -> Path:
    builder = BundleBuilder(root, window=(START, START + timedelta(days=1)))
    metadata = (
        {
            "record_count": 1,
            "max_events_per_channel": 1,
            "collection_truncated": True,
        }
        if limited
        else None
    )
    builder.add_evtx(
        "evtx-security",
        "Security",
        [make_event(START + timedelta(hours=2), 4624, "Security", record_id=2)],
        metadata=metadata,
    )
    builder.add_evtx(
        "evtx-sysmon",
        "Microsoft-Windows-Sysmon/Operational",
        [
            make_event(
                START + timedelta(hours=1),
                1,
                "Microsoft-Windows-Sysmon/Operational",
                record_id=1,
                fields={"Image": "C:\\Windows\\System32\\cmd.exe"},
            )
        ],
    )
    builder.add_auditpol(
        [
            AuditRow(
                "Process Creation",
                "{0CCE922B-69AE-11D9-BED3-505054503030}",
                "Success and Failure",
            )
        ]
    )
    return builder.write()


def test_capped_security_absence_is_indeterminate_not_unsatisfied(
    tmp_path: Path,
) -> None:
    limited_path = _build_limited_absence_bundle(
        tmp_path / "limited", limited=True
    )
    complete_path = _build_limited_absence_bundle(
        tmp_path / "complete", limited=False
    )
    _, limited_report = _analyze(limited_path, Limits())
    _, complete_report = _analyze(complete_path, Limits())

    limited_expectation = next(
        item
        for item in limited_report.expectations
        if item.id == "EXP-PROC-4688"
    )
    complete_expectation = next(
        item
        for item in complete_report.expectations
        if item.id == "EXP-PROC-4688"
    )
    assert limited_expectation.status == "indeterminate"
    assert complete_expectation.status == "unsatisfied"
    assert "LAC-EV-007" not in {
        item.finding_id for item in limited_report.findings
    }
    assert "LAC-EV-007" in {
        item.finding_id for item in complete_report.findings
    }


def _analyze(bundle_path: Path, limits: Limits):
    bundle = load_bundle(bundle_path)
    ingested = ingest_bundle(bundle, limits=limits)
    report = analyze_bundle(
        bundle,
        ingested,
        options=AnalysisOptions(now_utc=NOW, limits=limits),
    )
    return ingested, report


def test_aggregate_limit_keeps_earliest_events_and_marks_each_truncated_source(
    tmp_path: Path,
) -> None:
    path = _build_multi_source_bundle(tmp_path / "case Δ данные" / "bundle")
    limits = replace(Limits(), events_total=2)
    ingested, report = _analyze(path, limits)

    assert [(event.source_id, event.record_uid) for event in ingested.events] == [
        ("evtx-system", "event_record_id:1"),
        ("evtx-security", "event_record_id:2"),
    ]
    assert sum(source.stats.events for source in ingested.sources.values()) == 2
    for source_id in ("evtx-security", "evtx-system"):
        source = ingested.sources[source_id]
        assert source.stats.events == 1
        assert source.facts[f"source.{source_id}.events"] == 1
        assert any(warning.code == "event_limit" for warning in source.warnings)
    assert len(ingested.sources["evtx-malformed"].events) == 0
    assert any(warning.code == "malformed_xml" for warning in ingested.warnings)

    limit_findings = [item for item in report.findings if item.finding_id == "LAC-EV-015"]
    assert {item.affected_sources[0] for item in limit_findings} == {
        "evtx-security",
        "evtx-system",
    }
    assert all(item.evidence and item.trust_effect.value == "degraded" for item in limit_findings)
    assessments = {item.source_id: item for item in report.sources}
    assert assessments["evtx-security"].state == "degraded"
    assert "event_limit_reached" in assessments["evtx-security"].reasons
    assert "LAC-EV-013" in {item.finding_id for item in report.findings}
    expectations = {item.id: item for item in report.expectations}
    assert expectations["EXP-SEC-RETENTION"].status == "indeterminate"
    assert expectations["EXP-SEC-END"].status == "indeterminate"
    assert not any(item.finding_id == "LAC-EV-004" for item in report.findings)

    repeated_bundle = load_bundle(path)
    repeated_ingested = ingest_bundle(repeated_bundle, limits=limits)
    repeated_report = analyze_bundle(
        repeated_bundle,
        repeated_ingested,
        options=AnalysisOptions(now_utc=NOW, limits=limits),
    )
    assert JsonReportWriter().render(report) == JsonReportWriter().render(repeated_report)


def test_exact_aggregate_boundary_does_not_mark_complete_data_truncated(
    tmp_path: Path,
) -> None:
    path = _build_multi_source_bundle(tmp_path / "bundle")
    limits = replace(Limits(), events_total=4)
    ingested, report = _analyze(path, limits)

    assert len(ingested.events) == 4
    assert not any(warning.code == "event_limit" for warning in ingested.warnings)
    assert "LAC-EV-015" not in {item.finding_id for item in report.findings}
    assert ingested.sources["evtx-security"].stats.events == 2
    assert ingested.sources["evtx-system"].stats.events == 2


def test_zero_aggregate_capacity_is_explicit_and_does_not_keep_events(
    tmp_path: Path,
) -> None:
    path = _build_multi_source_bundle(tmp_path / "bundle")
    limits = replace(Limits(), events_total=0)
    ingested, report = _analyze(path, limits)

    assert ingested.events == ()
    assert all(source.stats.events == 0 for source in ingested.sources.values())
    assert {item.finding_id for item in report.findings} >= {"LAC-EV-015", "LAC-EV-013"}
    assert all(
        item.affected_sources for item in report.findings if item.finding_id == "LAC-EV-015"
    )


def test_per_source_cap_skips_malformed_rows_and_reports_partial_jsonl(
    tmp_path: Path,
) -> None:
    builder = BundleBuilder(tmp_path / "bundle", window=(START, START + timedelta(days=1)))
    builder.add_raw_source(
        "evtx-security",
        "jsonl_events",
        "sources/security.jsonl",
        (
            b"not-json\n"
            b'{"timestamp_utc":"2026-11-29T01:00:00Z","event_code":4624,"fields":{}}\n'
            b'{"timestamp_utc":"2026-11-29T02:00:00Z","event_code":4688,"fields":{}}\n'
        ),
        channel="Security",
    )
    path = builder.write()
    limits = replace(Limits(), events_per_source=1, events_total=10)
    ingested, report = _analyze(path, limits)

    source = ingested.sources["evtx-security"]
    assert source.stats.events == 1
    assert any(warning.code == "malformed_record" for warning in source.warnings)
    assert any(warning.code == "event_limit" for warning in source.warnings)
    assert [event.event_code for event in source.events] == [4624]
    assert "LAC-EV-015" in {item.finding_id for item in report.findings}


@pytest.mark.parametrize(
    "metadata",
    (
        {"collection_truncated": "true"},
        {"collection_truncated": None},
        {"record_count": -1},
        {"max_events_per_channel": 0},
        {"record_count": 3, "max_events_per_channel": 2},
        {
            "record_count": 1,
            "max_events_per_channel": 2,
            "collection_truncated": True,
        },
    ),
)
def test_invalid_event_limit_metadata_rejects_manifest(
    tmp_path: Path, metadata: dict[str, object]
) -> None:
    builder = BundleBuilder(tmp_path / "bundle")
    builder.add_evtx("evtx-security", "Security", [], metadata=metadata)
    path = builder.write()

    with pytest.raises(
        BundleError,
        match="record_count|max_events_per_channel|collection_truncated|truncated event count",
    ):
        load_bundle(path)
