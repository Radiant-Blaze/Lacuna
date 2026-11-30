from collections.abc import Mapping
from dataclasses import dataclass

from lacuna.model.artifacts import ArtifactRecord
from lacuna.model.bundle import LoadedBundle, SourceRef
from lacuna.model.events import EvidenceEvent, ParseWarning, SourceStats
from lacuna.model.facts import FactStore, FactValue


@dataclass(frozen=True, slots=True)
class IngestedSource:
    ref: SourceRef
    events: tuple[EvidenceEvent, ...]
    artifacts: tuple[ArtifactRecord, ...]
    facts: Mapping[str, FactValue]
    warnings: tuple[ParseWarning, ...]
    stats: SourceStats


@dataclass(frozen=True, slots=True)
class IngestedBundle:
    bundle: LoadedBundle
    sources: Mapping[str, IngestedSource]
    events: tuple[EvidenceEvent, ...]
    artifacts: tuple[ArtifactRecord, ...]
    facts: FactStore
    warnings: tuple[ParseWarning, ...]
