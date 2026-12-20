from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol

from lacuna.model.bundle import LoadedBundle
from lacuna.model.events import EventIndex, TimeWindow
from lacuna.model.facts import FactStore, FactValue
from lacuna.model.findings import FindingDraft
from lacuna.model.ingest import IngestedBundle
from lacuna.security.limits import Limits


@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    now_utc: datetime
    gap_min_seconds: int = 21_600
    gap_median_factor: float = 10.0
    gap_min_events: int = 10
    retention_slack_seconds: int = 3_600
    clock_future_tolerance_seconds: int = 300
    corroboration_tolerance_seconds: int = 120
    min_unmatched_executions: int = 3
    max_findings_per_type: int = 50
    limits: Limits = Limits()
    catalog_path: Path | None = None


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    bundle: LoadedBundle
    ingested: IngestedBundle
    window: TimeWindow
    facts: FactStore
    index: EventIndex
    options: AnalysisOptions
    warnings: tuple[str, ...]


def fact_count(value: FactValue | None) -> int:
    if not value:
        return 0
    if isinstance(value, (int, float, str)):
        return int(value)
    raise TypeError(f"expected a numeric count fact, got {type(value).__name__}")


class Analyzer(Protocol):
    id: str

    def analyze(self, ctx: AnalysisContext) -> Iterable[FindingDraft]: ...
