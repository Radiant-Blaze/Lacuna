import heapq
from collections.abc import Mapping
from datetime import UTC, datetime
from types import MappingProxyType

from lacuna.errors import IntegrityError
from lacuna.ingest.base import ParseContext
from lacuna.ingest.registry import get_parser
from lacuna.model.artifacts import ArtifactRecord
from lacuna.model.bundle import LoadedBundle, SourceRef
from lacuna.model.events import EvidenceEvent, ParseWarning, SourceStats
from lacuna.model.facts import FactValue, merge_facts
from lacuna.model.ingest import IngestedBundle, IngestedSource
from lacuna.security.limits import Limits
from lacuna.security.paths import safe_join, validate_source_path


class _ReverseEvent:
    __slots__ = ("event", "key")

    def __init__(self, event: EvidenceEvent) -> None:
        self.event = event
        self.key = (event.timestamp_utc, event.source_id, event.record_uid)

    def __lt__(self, other: "_ReverseEvent") -> bool:
        return self.key > other.key


class _BoundedEvents:
    """Keep the globally earliest events without retaining discarded records."""

    def __init__(self, capacity: int) -> None:
        self.capacity = capacity
        self.events: list[EvidenceEvent] = []
        self.heap: list[_ReverseEvent] | None = None
        self.dropped_by_source: dict[str, int] = {}

    def add(self, event: EvidenceEvent) -> None:
        key = (event.timestamp_utc, event.source_id, event.record_uid)
        if self.heap is None and len(self.events) < self.capacity:
            self.events.append(event)
            return
        if self.heap is None:
            self.heap = [_ReverseEvent(item) for item in self.events]
            heapq.heapify(self.heap)
            self.events = []
        if len(self.heap) < self.capacity:
            heapq.heappush(self.heap, _ReverseEvent(event))
        elif self.heap and key < self.heap[0].key:
            discarded = heapq.heapreplace(self.heap, _ReverseEvent(event))
            self._record_drop(discarded.event.source_id)
        else:
            self._record_drop(event.source_id)

    def _record_drop(self, source_id: str) -> None:
        self.dropped_by_source[source_id] = self.dropped_by_source.get(source_id, 0) + 1

    def selected(self) -> tuple[EvidenceEvent, ...]:
        events = [item.event for item in self.heap] if self.heap is not None else self.events
        return tuple(
            sorted(
                events,
                key=lambda event: (
                    event.timestamp_utc,
                    event.source_id,
                    event.record_uid,
                ),
            )
        )


def ingest_bundle(bundle: LoadedBundle, *, limits: Limits) -> IngestedBundle:
    integrity_source_ids = {
        issue.source_id for issue in bundle.integrity_errors if issue.source_id is not None
    }
    selector = _BoundedEvents(limits.events_total)
    source_records: dict[
        str,
        tuple[
            SourceRef,
            int,
            tuple[ArtifactRecord, ...],
            dict[str, FactValue],
            list[ParseWarning],
        ],
    ] = {}
    all_artifacts: list[ArtifactRecord] = []
    all_warnings: list[ParseWarning] = []

    for source in sorted(bundle.manifest.sources, key=lambda item: item.id):
        if source.id in integrity_source_ids:
            warning = ParseWarning(
                source.id,
                "integrity_skip",
                "source skipped because bundle integrity verification found an issue",
                None,
                "error",
            )
            source_records[source.id] = (source, 0, (), {}, [warning])
            continue

        parser = get_parser(source.kind)
        path = safe_join(bundle.root, validate_source_path(source.path), limits)
        try:
            result = parser.parse(source, path, ParseContext(source, limits, selector.add))
        except IntegrityError:
            raise
        except Exception as exc:
            result_artifacts: tuple[ArtifactRecord, ...] = ()
            result_facts: dict[str, FactValue] = {}
            result_warnings = [ParseWarning(source.id, "parser_exception", str(exc), None, "error")]
        else:
            # Parsers that do not emit through the optional sink retain their old
            # result contract; event parsers using it return an empty event list.
            for event in result.events:
                selector.add(event)
            result_artifacts = tuple(result.artifacts)
            result_facts = dict(result.facts)
            result_warnings = list(result.warnings)
        if (
            source.kind in {"evtx_xml", "jsonl_events"}
            and source.metadata.get("collection_truncated") is True
        ):
            result_warnings.append(
                ParseWarning(
                    source.id,
                    "collection_limit",
                    "collector metadata records that the configured "
                    "channel event limit was reached",
                    None,
                    "warning",
                )
            )
        sorted_artifacts = tuple(
            sorted(
                result_artifacts,
                key=lambda artifact: (
                    artifact.timestamp_utc or datetime.min.replace(tzinfo=UTC),
                    artifact.source_id,
                    artifact.artifact_id,
                ),
            )
        )
        source_records[source.id] = (
            source,
            parser.priority,
            sorted_artifacts,
            result_facts,
            result_warnings,
        )

    retained_events = selector.selected()
    retained_by_source: dict[str, list[EvidenceEvent]] = {}
    for event in retained_events:
        retained_by_source.setdefault(event.source_id, []).append(event)

    sources: dict[str, IngestedSource] = {}
    fact_items: list[tuple[str, int, Mapping[str, FactValue]]] = []
    for source_id, (source, priority, artifacts, result_facts, result_warnings) in sorted(
        source_records.items()
    ):
        source_events = tuple(retained_by_source.get(source_id, ()))
        dropped = selector.dropped_by_source.get(source_id, 0)
        if dropped:
            total = len(source_events) + dropped
            result_warnings.append(
                ParseWarning(
                    source_id,
                    "event_limit",
                    (
                        f"aggregate event limit {limits.events_total} omitted {dropped} "
                        f"of {total} valid events from this source"
                    ),
                    None,
                    "warning",
                )
            )
        first = source_events[0].timestamp_utc if source_events else None
        last = source_events[-1].timestamp_utc if source_events else None
        parse_errors = sum(warning.severity == "error" for warning in result_warnings)
        stats = SourceStats(
            source_id,
            len(source_events),
            len(artifacts),
            first,
            last,
            parse_errors,
            len(result_warnings),
        )
        source_facts = dict(result_facts)
        source_facts.update(
            _base_facts(
                source,
                len(source_events),
                len(artifacts),
                first,
                last,
                parse_errors,
            )
        )
        sources[source_id] = IngestedSource(
            ref=source,
            events=source_events,
            artifacts=artifacts,
            facts=MappingProxyType(source_facts),
            warnings=tuple(result_warnings),
            stats=stats,
        )
        all_artifacts.extend(artifacts)
        all_warnings.extend(result_warnings)
        fact_items.append((source_id, priority, source_facts))

    all_artifacts.sort(
        key=lambda artifact: (
            artifact.timestamp_utc or datetime.min.replace(tzinfo=UTC),
            artifact.source_id,
            artifact.artifact_id,
        )
    )
    fact_store_items = tuple(
        (source_id, priority, dict(values)) for source_id, priority, values in fact_items
    )
    return IngestedBundle(
        bundle=bundle,
        sources=MappingProxyType(sources),
        events=retained_events,
        artifacts=tuple(all_artifacts),
        facts=merge_facts(fact_store_items),
        warnings=tuple(
            sorted(
                all_warnings,
                key=lambda warning: (
                    warning.source_id,
                    warning.raw_ref or "",
                    warning.code,
                    warning.message,
                ),
            )
        ),
    )


def _base_facts(
    source: SourceRef,
    event_count: int,
    artifact_count: int,
    first: datetime | None,
    last: datetime | None,
    parse_errors: int,
) -> dict[str, FactValue]:
    source_id = source.id
    source_kind = source.kind
    channel = source.channel
    prefix = f"source.{source_id}"
    return {
        f"{prefix}.present": True,
        f"{prefix}.events": event_count,
        f"{prefix}.artifacts": artifact_count,
        f"{prefix}.first_utc": first,
        f"{prefix}.last_utc": last,
        f"{prefix}.parse_errors": parse_errors,
        f"{prefix}.channel": channel,
        f"{prefix}.kind": source_kind,
    }
