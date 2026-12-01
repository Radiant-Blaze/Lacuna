from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from lacuna.model.artifacts import ArtifactRecord
from lacuna.model.bundle import SourceRef
from lacuna.model.events import EvidenceEvent, ParseWarning
from lacuna.model.facts import FactValue
from lacuna.security.limits import Limits


@dataclass(frozen=True, slots=True)
class ParseContext:
    source: SourceRef
    limits: Limits
    event_sink: Callable[[EvidenceEvent], None] | None = None


@dataclass
class ParseResult:
    events: list[EvidenceEvent] = field(default_factory=list)
    artifacts: list[ArtifactRecord] = field(default_factory=list)
    facts: dict[str, FactValue] = field(default_factory=dict)
    warnings: list[ParseWarning] = field(default_factory=list)


class Parser(Protocol):
    kind: str
    priority: int

    def parse(self, source: SourceRef, path: Path, ctx: ParseContext) -> ParseResult: ...
