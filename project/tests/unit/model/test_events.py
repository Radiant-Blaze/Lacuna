from datetime import UTC, datetime, timedelta

from lacuna.model.events import EventIndex, EvidenceEvent


def event(source: str, channel: str | None, code: int | None, minutes: int) -> EvidenceEvent:
    when = datetime(2026, 11, 30, tzinfo=UTC) + timedelta(minutes=minutes)
    return EvidenceEvent(
        event_uid=f"{source}-{minutes}",
        source_id=source,
        source_kind="evtx_xml",
        timestamp_utc=when,
        timestamp_raw=when.isoformat(),
        channel=channel,
        provider=None,
        event_code=code,
        record_id=None,
        record_uid=str(minutes),
        computer=None,
        user_sid=None,
        user_name=None,
        fields={},
        raw_ref=f"event:{minutes}",
    )


def test_event_index_groups_counts_ranges_and_boundaries() -> None:
    index = EventIndex.build(
        (
            event("b", "Security", 4688, 2),
            event("a", "System", 7036, 1),
            event("a", "security", 4688, 0),
        )
    )
    assert [item.source_id for item in index.by_source("a")] == ["a", "a"]
    assert len(index.by_channel("SECURITY")) == 2
    assert len(index.by_code(4688)) == 2
    assert index.count(channel="security", event_code=4688) == 2
    assert index.count(start=datetime(2026, 11, 30, 0, 1, tzinfo=UTC)) == 2
    assert index.first("a") == index.by_source("a")[0]
    assert index.last("a") == index.by_source("a")[-1]
    between = index.between(
        datetime(2026, 11, 30, 0, 1, tzinfo=UTC),
        datetime(2026, 11, 30, 0, 2, tzinfo=UTC),
        exclude_source="a",
    )
    assert [item.source_id for item in between] == ["b"]
    assert (
        index.between(
            datetime(2026, 11, 30, 0, 2, tzinfo=UTC),
            datetime(2026, 11, 30, 0, 1, tzinfo=UTC),
        )
        == ()
    )
