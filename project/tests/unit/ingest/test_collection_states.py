from datetime import UTC, datetime
from pathlib import Path

from fixtures.builders import BundleBuilder, EventSpec

from lacuna.ingest import ingest_bundle
from lacuna.model.bundle import load_bundle
from lacuna.security.limits import Limits

TASK_SCHEDULER_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"
WHEN = datetime(2026, 11, 29, 10, 15, tzinfo=UTC)


def test_collection_states_remain_distinct_and_task_scheduler_is_reproducible(
    tmp_path: Path,
) -> None:
    builder = BundleBuilder(tmp_path / "bundle")
    builder.add_evtx(
        "evtx-task-scheduler",
        TASK_SCHEDULER_CHANNEL,
        [
            EventSpec(
                WHEN,
                200,
                TASK_SCHEDULER_CHANNEL,
                record_id=42,
                fields={"TaskName": r"\Synthetic\Updater", "ActionName": "synthetic.exe"},
            )
        ],
        metadata={
            "record_count": 1,
            "max_events_per_channel": 1,
            "collection_truncated": True,
        },
    )
    builder.add_evtx("evtx-empty", "Application", [])
    builder.add_raw_source(
        "evtx-malformed",
        "evtx_xml",
        "sources/malformed.xml",
        b"<Events><Event>",
        channel="System",
    )
    builder.add_missing(
        source_id="evtx-security",
        kind="evtx_xml",
        channel="Security",
        reason="access_denied",
        detail="Synthetic access-denied state.",
    )
    builder.add_missing(
        source_id="evtx-defender",
        kind="evtx_xml",
        channel="Microsoft-Windows-Windows Defender/Operational",
        reason="channel_not_found",
        detail="Synthetic absent-channel state.",
    )
    bundle_path = builder.write()

    first = ingest_bundle(load_bundle(bundle_path), limits=Limits())
    second = ingest_bundle(load_bundle(bundle_path), limits=Limits())

    missing = first.bundle.manifest.collection["missing"]
    assert [(item["source_id"], item["reason"]) for item in missing] == [
        ("evtx-security", "access_denied"),
        ("evtx-defender", "channel_not_found"),
    ]
    assert "evtx-security" not in first.sources
    assert "evtx-defender" not in first.sources

    task_source = first.sources["evtx-task-scheduler"]
    assert task_source.ref.channel == TASK_SCHEDULER_CHANNEL
    assert task_source.stats.events == 1
    assert task_source.events[0].event_code == 200
    assert task_source.events[0].fields["TaskName"] == r"\Synthetic\Updater"
    assert any(warning.code == "collection_limit" for warning in task_source.warnings)

    empty_source = first.sources["evtx-empty"]
    assert empty_source.stats.events == 0
    assert empty_source.stats.parse_errors == 0
    assert empty_source.warnings == ()

    malformed_source = first.sources["evtx-malformed"]
    assert malformed_source.stats.events == 0
    assert malformed_source.stats.parse_errors == 1
    assert any(warning.code == "malformed_xml" for warning in malformed_source.warnings)

    assert [
        (event.source_id, event.record_uid, event.timestamp_utc, dict(event.fields))
        for event in first.events
    ] == [
        (event.source_id, event.record_uid, event.timestamp_utc, dict(event.fields))
        for event in second.events
    ]
    assert [(warning.source_id, warning.code, warning.message) for warning in first.warnings] == [
        (warning.source_id, warning.code, warning.message) for warning in second.warnings
    ]
