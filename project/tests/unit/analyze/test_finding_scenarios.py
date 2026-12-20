from datetime import timedelta
from pathlib import Path

import pytest
from fixtures.analyze.scenarios import NOW, finding_scenario, malformed_source_scenario
from fixtures.builders import BundleBuilder, make_clean_bundle, make_event

from lacuna.analyze.base import AnalysisOptions
from lacuna.analyze.engine import analyze_bundle
from lacuna.analyze.facts import build_facts, resolve_window
from lacuna.ingest.orchestrator import ingest_bundle
from lacuna.model.bundle import load_bundle
from lacuna.security.limits import Limits

EXPECTED = {
    "LAC-EV-001": ("critical", "high"),
    "LAC-EV-002": ("high", "high"),
    "LAC-EV-003": ("medium", "medium"),
    "LAC-EV-004": ("medium", "medium"),
    "LAC-EV-005": ("medium", "medium"),
    "LAC-EV-006": ("medium", "high"),
    "LAC-EV-007": ("high", "medium"),
    "LAC-EV-008": ("medium", "medium"),
    "LAC-EV-009": ("high", "high"),
    "LAC-EV-010": ("medium", "medium"),
    "LAC-EV-011": ("high", "high"),
    "LAC-EV-012": ("medium", "high"),
    "LAC-EV-013": ("high", "high"),
    "LAC-EV-014": ("critical", "high"),
    "LAC-EV-015": ("high", "high"),
}


def analyze(path: Path, *, allow_unverified: bool = False):
    bundle = load_bundle(path, allow_unverified=allow_unverified)
    ingested = ingest_bundle(bundle, limits=Limits())
    return analyze_bundle(
        bundle,
        ingested,
        options=AnalysisOptions(now_utc=NOW),
    )


@pytest.mark.parametrize("finding_id", tuple(EXPECTED))
def test_finding_positive_scenario_has_expected_contract(tmp_path: Path, finding_id: str) -> None:
    path = finding_scenario(tmp_path / finding_id, finding_id)
    report = analyze(path, allow_unverified=finding_id == "LAC-EV-014")
    findings = [item for item in report.findings if item.finding_id == finding_id]

    assert findings, f"scenario failed to produce {finding_id}"
    assert all(
        (item.severity.value, item.confidence.value) == EXPECTED[finding_id] for item in findings
    )
    for item in findings:
        assert item.evidence
        assert all(ref.ref and len(ref.excerpt or "") <= 300 for ref in item.evidence)
        assert item.summary.strip()
        assert item.why_it_matters.strip()
        assert item.alternatives
        assert item.recommendations
        assert not any(
            forbidden in item.summary.casefold()
            for forbidden in ("compromised", "attacker", "breach", "proves")
        )
    if finding_id == "LAC-EV-001":
        assessment = next(item for item in report.sources if item.source_id == "evtx-security")
        assert assessment.reasons == ("clear_event:1102",)
    if finding_id == "LAC-EV-003":
        assessment = next(item for item in report.sources if item.source_id == "evtx-security")
        assert "service_interruption" in assessment.reasons
    repeated = analyze(path, allow_unverified=finding_id == "LAC-EV-014")
    assert [item.instance_id for item in report.findings] == [
        item.instance_id for item in repeated.findings
    ]


def test_scheduled_task_process_correlation_is_bounded(tmp_path: Path) -> None:
    builder = BundleBuilder(
        tmp_path / "task-correlation",
        created_utc=NOW,
        window=(NOW - timedelta(days=1), NOW),
    )
    task_channel = "Microsoft-Windows-TaskScheduler/Operational"
    sysmon_channel = "Microsoft-Windows-Sysmon/Operational"
    tasks = [
        make_event(
            NOW - timedelta(hours=12, seconds=hour),
            200,
            task_channel,
            fields={
                "TaskName": rf"\Synthetic\Task{hour}",
                "ActionName": rf"C:\Synthetic\task{hour}.exe",
            },
        )
        for hour in range(3)
    ]
    processes = [
        make_event(
            NOW - timedelta(hours=12),
            1,
            sysmon_channel,
            fields={"Image": r"C:\Other\other.exe", "ProcessId": "100"},
        )
    ]
    builder.add_evtx("evtx-task-scheduler", task_channel, tasks)
    builder.add_evtx("evtx-sysmon", sysmon_channel, processes)

    report = analyze(builder.write())
    correlation = [
        item
        for item in report.findings
        if item.finding_id == "LAC-EV-010"
        and item.dedupe_key == "execution-mismatch:task-scheduler-process"
    ]

    assert len(correlation) == 1
    assert correlation[0].facts["matched"] == "0"
    assert correlation[0].facts["unmatched"] == "3"
    assert {item.source_id for item in correlation[0].evidence} == {"evtx-task-scheduler"}

    matched_builder = BundleBuilder(
        tmp_path / "task-correlation-matched",
        created_utc=NOW,
        window=(NOW - timedelta(days=1), NOW),
    )
    matched_tasks = []
    matched_processes = []
    for index in range(3):
        matched_tasks.append(
            make_event(
                NOW - timedelta(hours=12, seconds=index),
                200,
                task_channel,
                fields={
                    "TaskName": rf"\Synthetic\Matched{index}",
                    "ActionName": rf"C:\Synthetic\matched{index}.exe",
                },
            )
        )
        matched_processes.append(
            make_event(
                NOW - timedelta(hours=12),
                1,
                sysmon_channel,
                fields={
                    "Image": rf"C:\Synthetic\matched{index}.exe",
                    "ProcessId": str(101 + index),
                },
            )
        )
    matched_builder.add_evtx("evtx-task-scheduler", task_channel, matched_tasks)
    matched_builder.add_evtx("evtx-sysmon", sysmon_channel, matched_processes)

    matched_report = analyze(matched_builder.write())
    assert not any(
        item.dedupe_key == "execution-mismatch:task-scheduler-process"
        for item in matched_report.findings
    )


def test_scheduled_task_correlation_duplicate_and_incomplete_inputs(
    tmp_path: Path,
) -> None:
    task_channel = "Microsoft-Windows-TaskScheduler/Operational"
    sysmon_channel = "Microsoft-Windows-Sysmon/Operational"

    missing_processes = BundleBuilder(
        tmp_path / "task-missing-process",
        created_utc=NOW,
        window=(NOW - timedelta(days=1), NOW),
    )
    missing_processes.add_evtx(
        "evtx-task-scheduler",
        task_channel,
        [
            make_event(
                NOW - timedelta(hours=12),
                200,
                task_channel,
                fields={"ActionName": rf"C:\Synthetic\missing{index}.exe"},
            )
            for index in range(3)
        ],
    )
    missing_report = analyze(missing_processes.write())
    assert not any(
        item.dedupe_key == "execution-mismatch:task-scheduler-process"
        for item in missing_report.findings
    )

    malformed_task = BundleBuilder(
        tmp_path / "task-malformed",
        created_utc=NOW,
        window=(NOW - timedelta(days=1), NOW),
    )
    malformed_task.add_raw_source(
        "evtx-task-scheduler",
        "evtx_xml",
        "sources/evtx-task-scheduler.xml",
        b"<Events><Event>",
        channel=task_channel,
    )
    malformed_task.add_evtx(
        "evtx-sysmon",
        sysmon_channel,
        [
            make_event(
                NOW - timedelta(hours=12),
                1,
                sysmon_channel,
                fields={"Image": rf"C:\Synthetic\process{index}.exe"},
            )
            for index in range(3)
        ],
    )
    malformed_report = analyze(malformed_task.write())
    assert not any(
        item.dedupe_key == "execution-mismatch:task-scheduler-process"
        for item in malformed_report.findings
    )

    limited_task = BundleBuilder(
        tmp_path / "task-limited",
        created_utc=NOW,
        window=(NOW - timedelta(days=1), NOW),
    )
    limited_task.add_evtx(
        "evtx-task-scheduler",
        task_channel,
        [
            make_event(
                NOW - timedelta(hours=12),
                200,
                task_channel,
                fields={"ActionName": rf"C:\Synthetic\limited{index}.exe"},
            )
            for index in range(3)
        ],
        metadata={"collection_truncated": True},
    )
    limited_task.add_evtx(
        "evtx-sysmon",
        sysmon_channel,
        [
            make_event(
                NOW - timedelta(hours=12),
                1,
                sysmon_channel,
                fields={"Image": rf"C:\Synthetic\other{index}.exe"},
            )
            for index in range(3)
        ],
    )
    limited_report = analyze(limited_task.write())
    assert not any(
        item.dedupe_key == "execution-mismatch:task-scheduler-process"
        for item in limited_report.findings
    )

    duplicate_task = BundleBuilder(
        tmp_path / "task-duplicates",
        created_utc=NOW,
        window=(NOW - timedelta(days=1), NOW),
    )
    duplicate_events = []
    for index in range(3):
        for record_id in (1, 2):
            duplicate_events.append(
                make_event(
                    NOW - timedelta(hours=12),
                    200,
                    task_channel,
                    record_id=record_id,
                    fields={"ActionName": rf"C:\Synthetic\duplicate{index}.exe"},
                )
            )
    duplicate_task.add_evtx(
        "evtx-task-scheduler",
        task_channel,
        duplicate_events,
    )
    duplicate_task.add_evtx(
        "evtx-sysmon",
        sysmon_channel,
        [
            make_event(
                NOW - timedelta(hours=12),
                1,
                sysmon_channel,
                fields={"Image": rf"C:\Synthetic\other{index}.exe"},
            )
            for index in range(3)
        ],
    )
    duplicate_report = analyze(duplicate_task.write())
    duplicate_finding = next(
        (
            item
            for item in duplicate_report.findings
            if item.dedupe_key == "execution-mismatch:task-scheduler-process"
        ),
        None,
    )
    assert duplicate_finding is not None
    assert duplicate_finding.facts["unmatched"] == "3"


def test_system_event_104_source_reason_matches_evidence(tmp_path: Path) -> None:
    builder = BundleBuilder(
        tmp_path / "system-clear",
        created_utc=NOW,
        window=(NOW - timedelta(days=1), NOW),
    )
    builder.add_evtx(
        "evtx-system",
        "System",
        [
            make_event(
                NOW - timedelta(hours=12),
                104,
                "System",
                fields={"Channel": "System"},
            )
        ],
    )
    report = analyze(builder.write())

    assessment = next(item for item in report.sources if item.source_id == "evtx-system")
    assert assessment.state == "suppressed"
    assert assessment.reasons == ("clear_event:104",)


@pytest.mark.parametrize("finding_id", tuple(EXPECTED))
def test_clean_counter_scenario_does_not_produce_finding(tmp_path: Path, finding_id: str) -> None:
    path = finding_scenario(tmp_path / f"clean-{finding_id}", finding_id, negative=True)
    report = analyze(path)
    assert finding_id not in {item.finding_id for item in report.findings}


def test_malformed_primary_source_is_indeterminate_for_other_findings(tmp_path: Path) -> None:
    report = analyze(malformed_source_scenario(tmp_path / "malformed"))
    found = {item.finding_id for item in report.findings}
    assert found == {"LAC-EV-013"}
    assert all(item.evidence for item in report.findings)


def test_security_clear_suppresses_retention_and_process_absence(
    tmp_path: Path,
) -> None:
    path = finding_scenario(tmp_path / "security-clear", "LAC-EV-001")
    report = analyze(path)
    assert "LAC-EV-001" in {item.finding_id for item in report.findings}
    assert not any(
        item.finding_id == "LAC-EV-005" and "evtx-security" in item.affected_sources
        for item in report.findings
    )
    proc = next(item for item in report.expectations if item.id == "EXP-PROC-4688")
    assert proc.status == "indeterminate"
    assert proc.reason == "source_suppressed"


@pytest.mark.parametrize(
    ("finding_id", "expectation_id"),
    [
        ("LAC-EV-007", "EXP-PROC-4688"),
        ("LAC-EV-008", "EXP-PS-4104-WINPS"),
    ],
)
def test_suppressed_expected_source_is_indeterminate(
    tmp_path: Path, finding_id: str, expectation_id: str
) -> None:
    path = finding_scenario(tmp_path / f"suppressed-{finding_id}", finding_id, suppressed=True)
    report = analyze(path)
    expectation = next(item for item in report.expectations if item.id == expectation_id)
    assert expectation.status == "indeterminate"
    assert expectation.reason == "source_suppressed"
    assert finding_id not in {item.finding_id for item in report.findings}


@pytest.mark.parametrize(
    "evidence_case",
    ("corroborated", "contradictory", "missing", "suppressed", "malformed", "indeterminate"),
)
def test_synthetic_evidence_quality_matrix(tmp_path: Path, evidence_case: str) -> None:
    if evidence_case == "corroborated":
        report = analyze(make_clean_bundle(tmp_path / evidence_case))
        assert "LAC-EV-010" not in {item.finding_id for item in report.findings}
        process_expectation = next(
            item for item in report.expectations if item.id == "EXP-PROC-4688"
        )
        assert process_expectation.status == "satisfied"
    elif evidence_case == "contradictory":
        report = analyze(finding_scenario(tmp_path / evidence_case, "LAC-EV-010"))
        disagreement = next(item for item in report.findings if item.finding_id == "LAC-EV-010")
        assert disagreement.facts["matched"] == "0"
        assert disagreement.facts["unmatched"] == "4"
        assert disagreement.evidence
        assert {item.source_id for item in disagreement.evidence} == {"evtx-sysmon"}
    elif evidence_case == "missing":
        report = analyze(finding_scenario(tmp_path / evidence_case, "LAC-EV-011"))
        assert "LAC-EV-011" in {item.finding_id for item in report.findings}
        assert "evtx-security" not in {item.source_id for item in report.sources}
    elif evidence_case == "suppressed":
        report = analyze(finding_scenario(tmp_path / evidence_case, "LAC-EV-001"))
        security = next(item for item in report.sources if item.source_id == "evtx-security")
        process_expectation = next(
            item for item in report.expectations if item.id == "EXP-PROC-4688"
        )
        assert security.state == "suppressed"
        assert process_expectation.status == "indeterminate"
    elif evidence_case in {"malformed", "indeterminate"}:
        report = analyze(malformed_source_scenario(tmp_path / evidence_case))
        security = next(item for item in report.sources if item.source_id == "evtx-security")
        assert "LAC-EV-013" in {item.finding_id for item in report.findings}
        assert security.state == "unavailable"
        if evidence_case == "indeterminate":
            process_expectation = next(
                item for item in report.expectations if item.id == "EXP-PROC-4688"
            )
            assert process_expectation.status == "indeterminate"
            assert process_expectation.reason == "required fact unavailable"


@pytest.mark.parametrize("event_code", (1100, 6006, 7036))
def test_eventlog_stop_events_suppress_both_continuity_sources(
    tmp_path: Path, event_code: int
) -> None:
    path = finding_scenario(
        tmp_path / f"eventlog-stop-{event_code}",
        "LAC-EV-003",
        service_event_code=event_code,
    )
    report = analyze(path)
    interruption = next(item for item in report.findings if item.finding_id == "LAC-EV-003")

    assert interruption.evidence
    expected_label = (
        "1100 service shutdown"
        if event_code == 1100
        else "6006 service stopped"
        if event_code == 6006
        else "7036 Event Log service stopped"
    )
    assert interruption.evidence[0].label == expected_label
    for source_id in ("evtx-security", "evtx-system"):
        assessment = next(item for item in report.sources if item.source_id == source_id)
        assert assessment.state == "suppressed"
        assert "service_interruption" in assessment.reasons


@pytest.mark.parametrize(
    ("event_code", "service_name", "service_state"),
    (
        (7036, "Windows Event Log", "running"),
        (7036, "Print Spooler", "stopped"),
        (7040, "Windows Event Log", "disabled"),
    ),
)
def test_non_interruption_service_events_do_not_suppress_event_logs(
    tmp_path: Path, event_code: int, service_name: str, service_state: str
) -> None:
    path = finding_scenario(
        tmp_path / f"non-interruption-{event_code}-{service_name}-{service_state}",
        "LAC-EV-003",
        service_event_code=event_code,
        service_name=service_name,
        service_state=service_state,
    )
    report = analyze(path)

    assert "LAC-EV-003" not in {item.finding_id for item in report.findings}
    bundle = load_bundle(path)
    ingested = ingest_bundle(bundle, limits=Limits())
    facts, _ = build_facts(bundle, ingested, resolve_window(bundle, ingested))
    assert facts.get("source.evtx-security.suppressed") is False
    assert facts.get("source.evtx-system.suppressed") is False
