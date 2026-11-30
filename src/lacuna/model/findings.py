from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingCategory(StrEnum):
    INTEGRITY = "integrity"
    COVERAGE = "coverage"
    CORROBORATION = "corroboration"
    CONFIGURATION = "configuration"
    COLLECTION = "collection"


class TrustEffect(StrEnum):
    SUPPRESSED = "suppressed"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    kind: str
    source_id: str | None
    ref: str
    timestamp_utc: datetime | None
    label: str
    excerpt: str | None


@dataclass(frozen=True, slots=True)
class FindingDraft:
    finding_id: str
    title: str
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    summary: str
    why_it_matters: str
    evidence: tuple[EvidenceRef, ...]
    facts: Mapping[str, str]
    alternatives: tuple[str, ...]
    recommendations: tuple[str, ...]
    attack: tuple[str, ...]
    references: tuple[str, ...]
    affected_sources: tuple[str, ...]
    affected_capabilities: tuple[str, ...]
    trust_effect: TrustEffect | None
    dedupe_key: str


@dataclass(frozen=True, slots=True)
class Finding(FindingDraft):
    instance_id: str
    earliest_evidence_utc: datetime | None
