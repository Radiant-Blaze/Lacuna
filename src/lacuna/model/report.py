from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from lacuna.model.events import TimeWindow
from lacuna.model.findings import Finding


@dataclass(frozen=True, slots=True)
class ExpectationResult:
    id: str
    title: str
    status: str
    reason: str
    expected: str
    found: str
    finding_instance_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SourceAssessment:
    source_id: str
    kind: str
    channel: str | None
    state: str
    reasons: tuple[str, ...]
    events: int
    first_utc: datetime | None
    last_utc: datetime | None
    parse_errors: int


@dataclass(frozen=True, slots=True)
class CoverageItem:
    capability: str
    state: str
    sources: tuple[str, ...]
    limits: tuple[str, ...]
    techniques: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReportSummary:
    sources_total: int
    sources_by_state: Mapping[str, int]
    findings_total: int
    findings_by_severity: Mapping[str, int]
    blind_capabilities: tuple[str, ...]
    top_judgments: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    schema: str
    tool_name: str
    tool_version: str
    generated_utc: datetime
    bundle_id: str
    manifest_sha256: str
    bundle_verified: bool
    window: TimeWindow
    host: Mapping[str, Any]
    summary: ReportSummary
    sources: tuple[SourceAssessment, ...]
    findings: tuple[Finding, ...]
    expectations: tuple[ExpectationResult, ...]
    coverage: tuple[CoverageItem, ...]
    method: Mapping[str, Any]
    warnings: tuple[str, ...]
