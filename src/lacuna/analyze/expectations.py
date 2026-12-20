import hashlib
from dataclasses import dataclass
from datetime import datetime
from operator import ge, gt, le, lt
from pathlib import Path
from typing import Any

import yaml

from lacuna.analyze.base import AnalysisContext, fact_count
from lacuna.analyze.partial import limited_sources_for_fact, source_event_limited
from lacuna.errors import AnalysisError
from lacuna.model.facts import FactValue
from lacuna.model.findings import (
    Confidence,
    EvidenceRef,
    FindingCategory,
    FindingDraft,
    Severity,
    TrustEffect,
)
from lacuna.model.report import ExpectationResult


@dataclass(frozen=True)
class Expectation:
    id: str
    kind: str
    title: str
    finding: str | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class Catalog:
    version: str
    sha256: str
    expectations: tuple[Expectation, ...]


def _default_catalog() -> Path:
    return Path(__file__).resolve().parents[1] / "catalog" / "expectations.yaml"


def _string_tuple(value: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value):
        raise AnalysisError(f"invalid finding definition field: {field_name}")
    return tuple(item for item in value if isinstance(item, str))


def load_catalog(path: Path | None = None) -> Catalog:
    catalog_path = path or _default_catalog()
    try:
        with catalog_path.open("rb") as stream:
            data_bytes = stream.read(512 * 1024 + 1)
    except OSError as exc:
        raise AnalysisError(f"cannot read expectation catalog: {exc}") from exc
    if len(data_bytes) > 512 * 1024:
        raise AnalysisError("expectation catalog exceeds 512 KiB")
    try:
        data = yaml.safe_load(data_bytes)
    except yaml.YAMLError as exc:
        raise AnalysisError(f"invalid expectation catalog YAML: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != "lacuna.expectations/1":
        raise AnalysisError("invalid expectation catalog schema")
    if set(data) - {"schema", "version", "expectations"}:
        raise AnalysisError("unknown expectation catalog key")
    rows = data.get("expectations")
    if not isinstance(rows, list):
        raise AnalysisError("expectations must be a list")
    allowed = {
        "id",
        "version",
        "kind",
        "title",
        "description",
        "applies_when",
        "expect",
        "missing_source",
        "on_unsatisfied",
        "on_indeterminate",
        "rationale",
        "limitations",
        "attack",
        "references",
    }
    result = []
    ids: set[str] = set()
    from lacuna.analyze.findings_catalog import FINDING_DEFS

    for row in rows:
        if not isinstance(row, dict) or set(row) - allowed:
            raise AnalysisError("invalid expectation definition")
        expectation_id = row.get("id")
        kind = row.get("kind")
        title = row.get("title")
        if (
            not isinstance(expectation_id, str)
            or not isinstance(title, str)
            or kind not in {"event_presence", "fact_check", "source_presence"}
        ):
            raise AnalysisError("invalid expectation fields")
        if expectation_id in ids:
            raise AnalysisError(f"duplicate expectation id: {expectation_id}")
        ids.add(expectation_id)
        unsatisfied = row.get("on_unsatisfied")
        finding = unsatisfied.get("finding") if isinstance(unsatisfied, dict) else None
        if finding is not None and finding not in FINDING_DEFS:
            raise AnalysisError(f"unknown finding reference: {finding}")
        if unsatisfied is not None and (
            not isinstance(unsatisfied, dict)
            or set(unsatisfied)
            - {
                "finding",
                "severity",
                "confidence",
            }
        ):
            raise AnalysisError("invalid on_unsatisfied")
        result.append(Expectation(expectation_id, kind, title, finding, dict(row)))
    if len(result) != 10:
        raise AnalysisError("expectation catalog must contain exactly 10 expectations")
    return Catalog(str(data.get("version")), hashlib.sha256(data_bytes).hexdigest(), tuple(result))


def _operator(op: str, actual: FactValue, expected: object) -> bool:
    if op == "exists":
        return actual is not None
    if op == "eq":
        return bool(actual == expected)
    if op == "neq":
        return bool(actual != expected)
    if op in {"lt", "lte", "gt", "gte"}:
        if actual is None:
            return False
        comparator = {"lt": lt, "lte": le, "gt": gt, "gte": ge}[op]
        if isinstance(actual, datetime) and isinstance(expected, datetime):
            return bool(comparator(actual, expected))
        if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
            return bool(comparator(actual, expected))
        if isinstance(actual, str) and isinstance(expected, str):
            return bool(comparator(actual, expected))
        raise AnalysisError("catalog comparison uses incompatible value types")
    if op == "in":
        if not isinstance(expected, (str, tuple, list, set, frozenset, dict)):
            raise AnalysisError("catalog membership expects a collection")
        return actual in expected
    if op == "contains":
        if actual is None:
            return False
        if not isinstance(actual, (str, tuple)):
            raise AnalysisError("catalog contains expects a string or tuple fact")
        return expected in actual
    raise AnalysisError(f"unknown catalog operator: {op}")


def _evaluate_applies(ctx: AnalysisContext, row: dict[str, Any]) -> str:
    applies = row.get("applies_when")
    if not applies:
        return "continue"
    clauses = applies.get("all") if isinstance(applies, dict) else None
    if clauses is None or not isinstance(clauses, list):
        raise AnalysisError(f"invalid applies_when for {row.get('id')}")
    for clause in clauses:
        if not isinstance(clause, dict) or "fact" not in clause or "op" not in clause:
            raise AnalysisError(f"invalid applies clause for {row.get('id')}")
        fact = ctx.facts.get(clause["fact"])
        if limited_sources_for_fact(ctx, clause["fact"]):
            return "indeterminate"
        if fact is None and clause["op"] != "exists":
            return "indeterminate"
        expected = clause.get("value")
        if not _operator(clause["op"], fact, expected):
            return "not_applicable"
    return "continue"


def _fact_result(ctx: AnalysisContext, clauses: list[dict[str, Any]]) -> tuple[str, str]:
    for clause in clauses:
        fact_name = clause.get("fact")
        if fact_name and limited_sources_for_fact(ctx, fact_name):
            return "indeterminate", f"{fact_name} is affected by an event-source limit"
        value_fact = clause.get("value_fact")
        if isinstance(value_fact, str) and limited_sources_for_fact(ctx, value_fact):
            return "indeterminate", f"{value_fact} is affected by an event-source limit"
        actual = ctx.facts.get(fact_name) if fact_name else None
        if actual is None:
            return "indeterminate", f"{fact_name} is unavailable"
        expected = clause.get("value")
        if "value_fact" in clause:
            expected = ctx.facts.get(clause["value_fact"])
            if expected is None:
                return "indeterminate", f"{clause['value_fact']} is unavailable"
            offset = clause.get("offset_seconds", 0)
            if isinstance(expected, datetime):
                from datetime import timedelta

                expected = expected + timedelta(seconds=offset)
        try:
            if not _operator(clause["op"], actual, expected):
                return "unsatisfied", f"{fact_name} did not meet {clause['op']} {expected}"
        except AnalysisError:
            raise
    return "satisfied", "all expected facts are satisfied"


def evaluate_expectations(
    ctx: AnalysisContext, catalog: Catalog
) -> tuple[tuple[ExpectationResult, tuple[FindingDraft, ...]], ...]:
    results: list[tuple[ExpectationResult, tuple[FindingDraft, ...]]] = []
    for expectation in catalog.expectations:
        row = expectation.raw
        applies = _evaluate_applies(ctx, row)
        if applies == "indeterminate":
            results.append(
                (
                    ExpectationResult(
                        expectation.id,
                        expectation.title,
                        "indeterminate",
                        "required fact unavailable",
                        "applies to the available facts",
                        "not evaluated",
                        (),
                    ),
                    (),
                )
            )
            continue
        if applies == "not_applicable":
            results.append(
                (
                    ExpectationResult(
                        expectation.id,
                        expectation.title,
                        "not_applicable",
                        "applies_when is false",
                        "applicable facts",
                        "conditions not met",
                        (),
                    ),
                    (),
                )
            )
            continue
        kind = expectation.kind
        status = "indeterminate"
        reason = "required evidence unavailable"
        found = "0"
        expected_text = "expected evidence"
        if kind == "event_presence":
            expect = row.get("expect", {})
            checks = expect.get("any_of")
            if not isinstance(checks, list):
                raise AnalysisError(f"invalid expect for {expectation.id}")
            satisfied = False
            limit_uncertain = False
            for check in checks:
                channel = check.get("channel")
                code = check.get("event_code")
                count = ctx.index.count(channel=channel, event_code=code)
                found = str(count)
                expected_text = f"{channel} event {code} >= {check.get('min_count', 1)}"
                source_present = False
                source_suppressed = False
                source_parse_failure = False
                source_limited = False
                for source_id, source in ctx.ingested.sources.items():
                    if (
                        source.ref.channel
                        and channel
                        and source.ref.channel.casefold() == channel.casefold()
                    ):
                        source_present = True
                        source_suppressed = ctx.facts.get(f"source.{source_id}.suppressed") is True
                        parse_errors = fact_count(ctx.facts.get(f"source.{source_id}.parse_errors"))
                        if source.stats.events == 0 and parse_errors > 0:
                            reason = "source_parse_failure"
                            status = "indeterminate"
                            source_parse_failure = True
                            break
                        source_limited = source_limited or source_event_limited(source)
                if source_suppressed:
                    status = "indeterminate"
                    reason = "source_suppressed"
                    break
                if source_parse_failure:
                    break
                if not source_present:
                    missing_source = row.get("missing_source", "indeterminate")
                    status = "unsatisfied" if missing_source == "unsatisfied" else "indeterminate"
                    reason = "missing_source"
                    if status == "indeterminate":
                        break
                if count >= check.get("min_count", 1):
                    satisfied = True
                    break
                if source_limited:
                    limit_uncertain = True
                    reason = "source_event_limit"
                    continue
                if source_present:
                    status = "unsatisfied"
                    reason = "no matching events"
            if satisfied:
                status = "satisfied"
                reason = "matching events found"
            elif limit_uncertain:
                status = "indeterminate"
                reason = "source_event_limit"
        elif kind == "fact_check":
            expect = row.get("expect", {})
            clauses = expect.get("any_of") or expect.get("all_of")
            if not isinstance(clauses, list):
                raise AnalysisError(f"invalid fact expect for {expectation.id}")
            status, reason = _fact_result(ctx, clauses)
            found = "fact condition evaluated"
            expected_text = "declared fact condition"
        elif kind == "source_presence":
            missing: list[str] = []
            expect = row.get("expect", {})
            for source_id in expect.get("sources", []):
                if ctx.facts.get(f"source.{source_id}.present") is not True:
                    missing.append(source_id)
            kinds = expect.get("kinds", [])
            for kind_name in kinds:
                if not any(ref.kind == kind_name for ref in ctx.bundle.manifest.sources):
                    missing.append(kind_name)
            if missing:
                status = "unsatisfied"
                found = "missing: " + ", ".join(sorted(missing))
                reason = "required source or kind is absent"
            else:
                status = "satisfied"
                found = "all required sources present"
                reason = "required sources found"
        unsatisfied = row.get("on_unsatisfied")
        finding_drafts: tuple[FindingDraft, ...] = ()
        finding_instance_ids: tuple[str, ...] = ()
        if status == "unsatisfied" and isinstance(unsatisfied, dict) and unsatisfied.get("finding"):
            finding_id = unsatisfied["finding"]
            from lacuna.analyze.findings_catalog import FINDING_DEFS

            definition = FINDING_DEFS[finding_id]
            severity = Severity(unsatisfied.get("severity", definition["default_severity"]))
            confidence = Confidence(unsatisfied.get("confidence", definition["default_confidence"]))
            dedupe_key = f"{expectation.id}:unsatisfied"
            if finding_id == "LAC-EV-005":
                # Retention-specific source and span are represented by direct facts.
                source_id = "evtx-security" if "SEC" in row["id"] else "evtx-system"
                dedupe_key = f"{source_id}:span:{'start' if 'RETENTION' in row['id'] else 'end'}"
                span = None
                if "RETENTION" in row["id"]:
                    activity_start = ctx.facts.get("activity.earliest_utc")
                    source_start = ctx.facts.get(f"source.{source_id}.first_utc")
                    if isinstance(activity_start, datetime) and isinstance(source_start, datetime):
                        span = activity_start - source_start
                else:
                    activity_end = ctx.facts.get("activity.latest_utc")
                    source_end = ctx.facts.get(f"source.{source_id}.last_utc")
                    if isinstance(activity_end, datetime) and isinstance(source_end, datetime):
                        span = activity_end - source_end
                if span is not None and span.total_seconds() >= 86400:
                    severity = Severity.HIGH
            evidence_source = (
                "evtx-security"
                if "SEC" in expectation.id or "PROC" in expectation.id
                else "evtx-sysmon"
            )
            evidence = (
                EvidenceRef(
                    "fact",
                    evidence_source,
                    expectation.id,
                    ctx.window.start_utc if ctx.window.start_utc else None,
                    expectation.title,
                    found,
                ),
            )
            trust = TrustEffect.UNAVAILABLE if finding_id == "LAC-EV-011" else TrustEffect.DEGRADED
            if (
                finding_id == "LAC-EV-009"
                and ctx.facts.get("config.sysmon.service_state") == "stopped"
            ):
                trust = TrustEffect.SUPPRESSED
            category = definition["category"]
            if not isinstance(category, FindingCategory):
                category = FindingCategory(str(category))
            limitation = row.get("limitations")
            alternatives = (str(limitation),) if limitation else ()
            recommendations = {
                "LAC-EV-002": ("Compare the audit policy snapshot with 4719 history.",),
                "LAC-EV-005": ("Collect the affected event log across the activity window.",),
                "LAC-EV-007": ("Compare Security 4688 events with an independent process source.",),
                "LAC-EV-008": (
                    "Compare PowerShell configuration and event exports for the window.",
                ),
                "LAC-EV-009": ("Review Sysmon service and configuration history for the window.",),
                "LAC-EV-011": (
                    "Collect the missing source or configuration export for the window.",
                ),
            }.get(
                finding_id,
                ("Collect independent evidence for the same investigation window.",),
            )
            draft = FindingDraft(
                finding_id,
                str(definition["title"]),
                category,
                severity,
                confidence,
                reason,
                "The unavailable evidence limits confidence in this capability.",
                evidence,
                {"expectation": expectation.id},
                alternatives,
                recommendations,
                _string_tuple(definition["attack"], "attack"),
                _string_tuple(definition["references"], "references"),
                (evidence_source,),
                (),
                trust,
                dedupe_key,
            )
            finding_drafts = (draft,)
        result = ExpectationResult(
            expectation.id,
            expectation.title,
            status,
            reason,
            expected_text,
            found,
            finding_instance_ids,
        )
        results.append((result, finding_drafts))
    return tuple(results)
