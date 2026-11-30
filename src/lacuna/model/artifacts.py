from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    artifact_id: str
    source_id: str
    kind: str
    name: str
    path: str | None
    timestamp_utc: datetime | None
    attributes: Mapping[str, str]
