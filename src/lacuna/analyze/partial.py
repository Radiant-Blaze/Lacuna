from __future__ import annotations

from lacuna.analyze.base import AnalysisContext
from lacuna.model.ingest import IngestedSource

_EVENT_LIMIT_CODES = frozenset({"event_limit", "collection_limit"})


def source_event_limited(source: IngestedSource) -> bool:
    return any(warning.code in _EVENT_LIMIT_CODES for warning in source.warnings)


def limited_sources_for_fact(ctx: AnalysisContext, fact_name: str) -> tuple[str, ...]:
    if fact_name.startswith("source."):
        for source_id, source in ctx.ingested.sources.items():
            prefix = f"source.{source_id}."
            if fact_name.startswith(prefix) and fact_name[len(prefix) :] in {
                "events",
                "first_utc",
                "last_utc",
            }:
                return (source_id,) if source_event_limited(source) else ()
        return ()
    if fact_name.startswith("activity.") and not fact_name.startswith("activity.prefetch_"):
        return tuple(
            sorted(
                source_id
                for source_id, source in ctx.ingested.sources.items()
                if source_event_limited(source)
            )
        )
    return ()
