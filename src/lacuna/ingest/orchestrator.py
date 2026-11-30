from collections.abc import Mapping
from datetime import UTC, datetime
from types import MappingProxyType

from lacuna.ingest.base import ParseContext
from lacuna.ingest.registry import get_parser
from lacuna.model.artifacts import ArtifactRecord
from lacuna.model.bundle import LoadedBundle, SourceRef
from lacuna.model.events import EvidenceEvent, ParseWarning, SourceStats
from lacuna.model.facts import FactValue, merge_facts
from lacuna.model.ingest import IngestedBundle, IngestedSource
from lacuna.security.limits import Limits
from lacuna.security.paths import safe_join, validate_source_path


def ingest_bundle(bundle: LoadedBundle, *, limits: Limits) -> IngestedBundle:
    integrity_source_ids = {
        issue.source_id for issue in bundle.integrity_errors if issue.source_id is not None
    }
    sources: dict[str, IngestedSource] = {}
    all_events: list[EvidenceEvent] = []
    all_artifacts: list[ArtifactRecord] = []
    all_warnings: list[ParseWarning] = []
    fact_items: list[tuple[str, int, Mapping[str, FactValue]]] = []

    for source in sorted(bundle.manifest.sources, key=lambda item: item.id):
        if source.id in integrity_source_ids:
            warning = ParseWarning(
                source.id,
                "integrity_skip",
                "source skipped because bundle integrity verification found an issue",
                None,
                "error",
            )
            stats = SourceStats(source.id, 0, 0, None, None, 1, 1)
            base_facts = _base_facts(source, 0, 0, None, None, 1)
            sources[source.id] = IngestedSource(
                ref=source,
                events=(),
                artifacts=(),
                facts=MappingProxyType(base_facts),
                warnings=(warning,),
                stats=stats,
            )
            all_warnings.append(warning)
            fact_items.append((source.id, 0, base_facts))
            continue

        parser = get_parser(source.kind)
        path = safe_join(bundle.root, validate_source_path(source.path), limits)
        try:
            result = parser.parse(source, path, ParseContext(source, limits))
        except Exception as exc:
            warning = ParseWarning(
                source.id,
                "parser_exception",
                str(exc),
                None,
                "error",
            )
            result_events: tuple[EvidenceEvent, ...] = ()
            result_artifacts: tuple[ArtifactRecord, ...] = ()
            result_facts: dict[str, FactValue] = {}
            result_warnings = [warning]
        else:
            result_events = tuple(result.events)
            result_artifacts = tuple(result.artifacts)
            result_facts = dict(result.facts)
            result_warnings = list(result.warnings)

        sorted_events = tuple(
            sorted(
                result_events,
                key=lambda event: (event.timestamp_utc, event.source_id, event.record_uid),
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
        first = sorted_events[0].timestamp_utc if sorted_events else None
        last = sorted_events[-1].timestamp_utc if sorted_events else None
        parse_errors = sum(warning.severity == "error" for warning in result_warnings)
        stats = SourceStats(
            source.id,
            len(sorted_events),
            len(sorted_artifacts),
            first,
            last,
            parse_errors,
            len(result_warnings),
        )
        base_facts = _base_facts(
            source,
            len(sorted_events),
            len(sorted_artifacts),
            first,
            last,
            parse_errors,
        )
        result_facts.update(base_facts)
        ingested_source = IngestedSource(
            ref=source,
            events=sorted_events,
            artifacts=sorted_artifacts,
            facts=MappingProxyType(dict(result_facts)),
            warnings=tuple(result_warnings),
            stats=stats,
        )
        sources[source.id] = ingested_source
        all_events.extend(sorted_events)
        all_artifacts.extend(sorted_artifacts)
        all_warnings.extend(result_warnings)
        fact_items.append((source.id, parser.priority, result_facts))

    all_events.sort(key=lambda event: (event.timestamp_utc, event.source_id, event.record_uid))
    all_artifacts.sort(
        key=lambda artifact: (
            artifact.timestamp_utc or datetime.min.replace(tzinfo=UTC),
            artifact.source_id,
            artifact.artifact_id,
        )
    )
    if len(all_events) > limits.events_total:
        all_events = all_events[: limits.events_total]
        all_warnings.append(
            ParseWarning(
                "",
                "event_limit",
                f"total event limit exceeded ({limits.events_total}); kept earliest events",
                None,
                "warning",
            )
        )
    fact_store_items = tuple(
        (source_id, priority, dict(values)) for source_id, priority, values in fact_items
    )
    return IngestedBundle(
        bundle=bundle,
        sources=MappingProxyType(sources),
        events=tuple(all_events),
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
