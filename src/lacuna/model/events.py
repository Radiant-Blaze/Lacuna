from bisect import bisect_left, bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Literal


@dataclass(frozen=True, slots=True)
class TimeWindow:
    start_utc: datetime | None
    end_utc: datetime | None
    explicit: bool


@dataclass(frozen=True, slots=True)
class EvidenceEvent:
    event_uid: str
    source_id: str
    source_kind: str
    timestamp_utc: datetime
    timestamp_raw: str
    channel: str | None
    provider: str | None
    event_code: int | None
    record_id: int | None
    record_uid: str
    computer: str | None
    user_sid: str | None
    user_name: str | None
    fields: Mapping[str, str]
    raw_ref: str
    parse_confidence: float = 1.0


@dataclass(frozen=True, slots=True)
class ParseWarning:
    source_id: str
    code: str
    message: str
    raw_ref: str | None
    severity: Literal["info", "warning", "error"]


@dataclass(frozen=True, slots=True)
class SourceStats:
    source_id: str
    events: int
    artifacts: int
    first_utc: datetime | None
    last_utc: datetime | None
    parse_errors: int
    warnings: int


def _event_key(event: EvidenceEvent) -> tuple[datetime, str, str]:
    return event.timestamp_utc, event.source_id, event.record_uid


class EventIndex:
    def __init__(self, events: tuple[EvidenceEvent, ...]) -> None:
        self._events = tuple(sorted(events, key=_event_key))
        by_source: dict[str, list[EvidenceEvent]] = {}
        by_channel: dict[str, list[EvidenceEvent]] = {}
        by_code: dict[int, list[EvidenceEvent]] = {}
        for event in self._events:
            by_source.setdefault(event.source_id, []).append(event)
            if event.channel is not None:
                by_channel.setdefault(event.channel.casefold(), []).append(event)
            if event.event_code is not None:
                by_code.setdefault(event.event_code, []).append(event)
        self._by_source = {key: tuple(value) for key, value in by_source.items()}
        self._by_channel = {key: tuple(value) for key, value in by_channel.items()}
        self._by_code = {key: tuple(value) for key, value in by_code.items()}
        self._all_times = tuple(event.timestamp_utc for event in self._events)
        self._channel_times = {
            key: tuple(event.timestamp_utc for event in value)
            for key, value in self._by_channel.items()
        }
        self._code_times = {
            key: tuple(event.timestamp_utc for event in value)
            for key, value in self._by_code.items()
        }

    @classmethod
    def build(cls, events: tuple[EvidenceEvent, ...]) -> "EventIndex":
        return cls(events)

    def by_source(self, source_id: str) -> tuple[EvidenceEvent, ...]:
        return self._by_source.get(source_id, ())

    def by_channel(self, channel: str) -> tuple[EvidenceEvent, ...]:
        return self._by_channel.get(channel.casefold(), ())

    def by_code(self, event_code: int) -> tuple[EvidenceEvent, ...]:
        return self._by_code.get(event_code, ())

    def count(
        self,
        *,
        channel: str | None = None,
        event_code: int | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> int:
        if channel is not None:
            candidates = self._by_channel.get(channel.casefold(), ())
            times = self._channel_times.get(channel.casefold(), ())
        elif event_code is not None:
            candidates = self._by_code.get(event_code, ())
            times = self._code_times.get(event_code, ())
        else:
            candidates = self._events
            times = self._all_times
        left = bisect_left(times, start) if start is not None else 0
        right = bisect_right(times, end) if end is not None else len(times)
        if channel is not None and event_code is not None:
            return sum(
                event.event_code == event_code for event in candidates[left:right]
            )
        return max(0, right - left)

    def first(self, source_id: str) -> EvidenceEvent | None:
        events = self._by_source.get(source_id, ())
        return events[0] if events else None

    def last(self, source_id: str) -> EvidenceEvent | None:
        events = self._by_source.get(source_id, ())
        return events[-1] if events else None

    def between(
        self,
        start: datetime,
        end: datetime,
        *,
        exclude_source: str | None = None,
    ) -> tuple[EvidenceEvent, ...]:
        if end < start:
            return ()
        left = bisect_left(self._all_times, start)
        right = bisect_right(self._all_times, end)
        return tuple(
            event
            for event in self._events[left:right]
            if event.source_id != exclude_source
        )
