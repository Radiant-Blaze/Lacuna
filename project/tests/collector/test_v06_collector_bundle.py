from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fixtures.builders import BundleBuilder, EventSpec
from validate_v06_collector_bundle import (
    TASK_SCHEDULER_CHANNEL,
    TASK_SCHEDULER_SOURCE_ID,
    ValidationError,
    compare_collector_bundles,
    main,
    validate_collector_bundle,
)

from lacuna.model.bundle import BundleError

WHEN = datetime(2026, 11, 29, 10, 15, tzinfo=UTC)
MAX_EVENTS = 2


def _event(index: int) -> EventSpec:
    return EventSpec(
        WHEN + timedelta(minutes=index),
        200,
        TASK_SCHEDULER_CHANNEL,
        record_id=index + 1,
        fields={"TaskName": rf"\Synthetic\Task{index}"},
    )


def _bundle(
    path: Path,
    *,
    events: tuple[EventSpec, ...] = (_event(0),),
    missing_reason: str | None = None,
    host: dict[str, object] | None = None,
    bundle_id: str = "first",
    created_utc: datetime = WHEN,
) -> Path:
    builder = BundleBuilder(path, bundle_id=bundle_id, created_utc=created_utc)
    if events:
        builder.add_evtx(
            TASK_SCHEDULER_SOURCE_ID,
            TASK_SCHEDULER_CHANNEL,
            events,
            metadata={
                "record_count": len(events),
                "max_events_per_channel": MAX_EVENTS,
                "collection_truncated": len(events) == MAX_EVENTS,
            },
        )
    if missing_reason is not None:
        builder.add_missing(
            source_id=TASK_SCHEDULER_SOURCE_ID,
            kind="evtx_xml",
            channel=TASK_SCHEDULER_CHANNEL,
            reason=missing_reason,
            detail="Synthetic collection state.",
        )
    result = builder.write(manifest_overrides={"host": host or {}})
    (result / "sources").mkdir(exist_ok=True)
    document = json.loads((result / "manifest.json").read_text(encoding="utf-8"))
    document["collection"]["commands"] = [
        "Get-WinEvent -ListLog",
        "Get-WinEvent -FilterHashtable",
    ]
    (result / "manifest.json").write_text(
        json.dumps(document, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return result


def test_v06_bundle_validator_checks_minimal_collection_and_hashes(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path / "task-scheduler")

    result = validate_collector_bundle(bundle, max_events=MAX_EVENTS, expected="present")

    assert result.source_count == 1
    assert result.event_count == 1
    assert result.missing_reason is None
    assert len(result.source_hashes) == 1


def test_v06_bundle_validator_cli_reports_hash_and_event_results(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bundle = _bundle(tmp_path / "task-scheduler-cli")

    assert main([str(bundle), "--max-events", str(MAX_EVENTS), "--expect", "present"]) == 0

    output = capsys.readouterr().out
    assert "V06 bundle validation passed: 1 Task Scheduler source(s)" in output
    assert "SHA-256 verified for 1 collected file(s)" in output
    assert "Task Scheduler event count: 1" in output


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("channel_not_found", "unavailable"),
        ("channel_disabled", "unavailable"),
        ("access_denied", "access_denied"),
    ],
)
def test_v06_bundle_validator_distinguishes_channel_failure_states(
    tmp_path: Path,
    reason: str,
    expected: str,
) -> None:
    bundle = _bundle(
        tmp_path / reason,
        events=(),
        missing_reason=reason,
    )

    result = validate_collector_bundle(bundle, max_events=MAX_EVENTS, expected=expected)

    assert result.source_count == 0
    assert result.missing_reason == reason


def test_v06_bundle_validator_rejects_unrelated_host_data(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path / "host-data", host={"hostname": "must-not-be-collected"})

    with pytest.raises(ValidationError, match="unrelated host data"):
        validate_collector_bundle(bundle, max_events=MAX_EVENTS)


def test_v06_bundle_validator_rejects_unrelated_source_files(tmp_path: Path) -> None:
    builder = BundleBuilder(tmp_path / "extra-source")
    builder.add_evtx(TASK_SCHEDULER_SOURCE_ID, TASK_SCHEDULER_CHANNEL, [_event(0)])
    builder.add_evtx("evtx-system", "System", [_event(0)])
    bundle = builder.write(manifest_overrides={"host": {}})
    document = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    document["collection"]["commands"] = ["Get-WinEvent -FilterHashtable"]
    (bundle / "manifest.json").write_text(
        json.dumps(document, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValidationError, match="unrelated evidence sources"):
        validate_collector_bundle(bundle, max_events=MAX_EVENTS)


def test_v06_bundle_validator_rejects_tampered_source_hash(tmp_path: Path) -> None:
    builder = BundleBuilder(tmp_path / "tampered")
    builder.add_evtx(
        TASK_SCHEDULER_SOURCE_ID,
        TASK_SCHEDULER_CHANNEL,
        [_event(0)],
        metadata={
            "record_count": 1,
            "max_events_per_channel": MAX_EVENTS,
            "collection_truncated": False,
        },
    )
    builder.write()
    builder.tamper(TASK_SCHEDULER_SOURCE_ID, mode="byte")

    with pytest.raises(BundleError, match="hash_mismatch"):
        validate_collector_bundle(tmp_path / "tampered", max_events=MAX_EVENTS)


def test_v06_bundle_validator_rejects_event_count_above_cap(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path / "over-cap", events=(_event(0), _event(1), _event(2)))

    with pytest.raises(BundleError, match="record_count exceeds"):
        validate_collector_bundle(bundle, max_events=MAX_EVENTS)


def test_v06_semantic_comparison_ignores_only_generated_ids_and_times(tmp_path: Path) -> None:
    first = _bundle(
        tmp_path / "first",
        bundle_id="bundle-one",
        created_utc=WHEN,
    )
    second = _bundle(
        tmp_path / "second",
        bundle_id="bundle-two",
        created_utc=WHEN + timedelta(days=1),
    )

    assert compare_collector_bundles(first, second)
