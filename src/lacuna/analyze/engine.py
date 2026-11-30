import hashlib
from datetime import datetime

from lacuna import __version__
from lacuna.analyze.base import AnalysisContext, AnalysisOptions
from lacuna.analyze.corroboration import analyze_execution_disagreement
from lacuna.analyze.coverage import build_coverage
from lacuna.analyze.direct import (
    analyze_audit,
    analyze_clears,
    analyze_clock,
    analyze_gaps,
    analyze_parse_failures,
    analyze_readiness,
    analyze_service,
)
from lacuna.analyze.expectations import evaluate_expectations, load_catalog
from lacuna.analyze.facts import build_facts, resolve_window
from lacuna.analyze.integrity import analyze_integrity
from lacuna.errors import AnalysisError
from lacuna.model.bundle import LoadedBundle
from lacuna.model.events import EventIndex
from lacuna.model.findings import (
    Confidence,
    EvidenceRef,
    Finding,
    FindingDraft,
    Severity,
    TrustEffect,
)
from lacuna.model.ingest import IngestedBundle
from lacuna.model.report import AnalysisReport, ReportSummary, SourceAssessment


def _instance_id(finding_id: str, dedupe_key: str) -> str:
    payload = f"{finding_id}\x1f{dedupe_key}".encode()
    return f"{finding_id}:{hashlib.sha256(payload).hexdigest()[:12]}"


def _severity_rank(value: Severity) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[value.value]


def _confidence_rank(value: Confidence) -> int:
    return {"high": 2, "medium": 1, "low": 0}[value.value]


def _dedupe(drafts: tuple[FindingDraft, ...], max_per_type: int) -> tuple[Finding, ...]:
    merged: dict[tuple[str, str], FindingDraft] = {}
    for draft in drafts:
        if not draft.evidence:
            raise AnalysisError(f"finding draft has no evidence: {draft.finding_id}")
        key = (draft.finding_id, draft.dedupe_key)
        current = merged.get(key)
        if current is None:
            merged[key] = draft
            continue
        evidence = tuple(dict.fromkeys(current.evidence + draft.evidence))
        severity = (
            draft.severity
            if _severity_rank(draft.severity) > _severity_rank(current.severity)
            else current.severity
        )
        confidence = (
            draft.confidence
            if _confidence_rank(draft.confidence) > _confidence_rank(current.confidence)
            else current.confidence
        )
        earliest = tuple(item.timestamp_utc for item in evidence if item.timestamp_utc is not None)
        merged[key] = FindingDraft(
            current.finding_id,
            current.title,
            current.category,
            severity,
            confidence,
            current.summary,
            current.why_it_matters,
            evidence,
            dict(current.facts),
            tuple(sorted(set(current.alternatives + draft.alternatives))),
            tuple(sorted(set(current.recommendations + draft.recommendations))),
            tuple(sorted(set(current.attack + draft.attack))),
            tuple(sorted(set(current.references + draft.references))),
            tuple(sorted(set(current.affected_sources + draft.affected_sources))),
            tuple(sorted(set(current.affected_capabilities + draft.affected_capabilities))),
            current.trust_effect,
            current.dedupe_key,
        )
    by_type: dict[str, list[tuple[str, FindingDraft]]] = {}
    for (finding_id, dedupe_key), draft in merged.items():
        by_type.setdefault(finding_id, []).append((dedupe_key, draft))
    kept: list[Finding] = []
    for finding_id in sorted(by_type):
        candidates = by_type[finding_id]
        candidates.sort(
            key=lambda item: (
                -_severity_rank(item[1].severity),
                -_confidence_rank(item[1].confidence),
                min(
                    (ref.timestamp_utc for ref in item[1].evidence if ref.timestamp_utc),
                    default=datetime.max.replace(tzinfo=None),
                ).isoformat(),
                _instance_id(item[1].finding_id, item[1].dedupe_key),
            )
        )
        for dedupe_key, draft in candidates[:max_per_type]:
            times = tuple(
                ref.timestamp_utc for ref in draft.evidence if ref.timestamp_utc is not None
            )
            earliest = min(times) if times else None
            kept.append(
                Finding(
                    **{
                        field: getattr(draft, field)
                        for field in (
                            "finding_id",
                            "title",
                            "category",
                            "severity",
                            "confidence",
                            "summary",
                            "why_it_matters",
                            "evidence",
                            "facts",
                            "alternatives",
                            "recommendations",
                            "attack",
                            "references",
                            "affected_sources",
                            "affected_capabilities",
                            "trust_effect",
                            "dedupe_key",
                        )
                    },
                    instance_id=_instance_id(draft.finding_id, dedupe_key),
                    earliest_evidence_utc=earliest,
                )
            )
    kept.sort(
        key=lambda finding: (
            -_severity_rank(finding.severity),
            -_confidence_rank(finding.confidence),
            finding.finding_id,
            finding.earliest_evidence_utc
            or datetime.max.replace(tzinfo=__import__("datetime").timezone.utc),
            finding.instance_id,
        )
    )
    return tuple(kept[:500])


def _direct_collection_findings(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts: list[FindingDraft] = []
    missing = tuple(ctx.bundle.manifest.collection.get("missing", []))
    if ctx.window.explicit:
        for entry in sorted(missing, key=lambda item: str(item)):
            source_id = entry.get("source_id") or entry.get("channel") or "unspecified source"
            severity = Severity.HIGH if source_id == "evtx-security" else Severity.MEDIUM
            evidence = (
                EvidenceRef(
                    "fact",
                    "bundle",
                    "collection.missing",
                    None,
                    "Collection missing entry",
                    entry.get("detail") or entry.get("reason") or "missing",
                ),
            )
            drafts.append(
                FindingDraft(
                    "LAC-EV-011",
                    "Expected evidence source was not collected",
                    __import__(
                        "lacuna.model.findings", fromlist=["FindingCategory"]
                    ).FindingCategory.COLLECTION,
                    severity,
                    Confidence.HIGH,
                    f"The bundle does not contain {source_id}.",
                    "Missing evidence limits the investigation regardless of host state.",
                    evidence,
                    {"source_id": source_id, "reason": entry.get("reason", "collection_error")},
                    ("Not requested or access denied.", "The source was collected but omitted."),
                    ("Re-collect with elevation.", "Collect from WEF, SIEM, or EDR."),
                    (),
                    (),
                    (source_id,) if source_id.startswith("evtx-") else (),
                    (),
                    TrustEffect.UNAVAILABLE,
                    f"{source_id}:missing",
                )
            )
    sysmon_state = ctx.facts.get("config.sysmon.service_state")
    sysmon_present = ctx.facts.get("source.evtx-sysmon.present")
    sysmon_disabled = ctx.facts.get("config.channel.sysmon_operational.enabled") is False
    if (
        ctx.window.explicit
        and sysmon_state == "running"
        and sysmon_present is not True
        and not sysmon_disabled
        and int(ctx.facts.get("activity.executions_4688") or 0) > 0
    ):
        evidence = (
            EvidenceRef(
                "fact",
                "evtx-sysmon",
                "activity.executions_4688",
                ctx.window.start_utc,
                "4688 executions prove activity",
                str(ctx.facts.get("activity.executions_4688")),
            ),
        )
        drafts.append(
            FindingDraft(
                "LAC-EV-011",
                "Expected evidence source was not collected",
                __import__(
                    "lacuna.model.findings", fromlist=["FindingCategory"]
                ).FindingCategory.COLLECTION,
                Severity.MEDIUM,
                Confidence.HIGH,
                "The configured Sysmon source was not collected.",
                "Missing Sysmon evidence limits process, file, and registry context.",
                evidence,
                {"source_id": "evtx-sysmon"},
                ("Not requested.", "The channel does not exist on this build."),
                ("Re-collect Sysmon exports.", "Collect EDR telemetry."),
                (),
                (),
                ("evtx-sysmon",),
                ("process_execution", "file_creation"),
                TrustEffect.UNAVAILABLE,
                "evtx-sysmon:missing",
            )
        )

    state = ctx.facts.get("config.sysmon.service_state")
    stopped_events = tuple(
        event
        for event in ctx.index.by_code(4)
        if "stop" in " ".join(event.fields.values()).casefold()
    )
    stopped_events += tuple(
        event
        for event in ctx.index.by_code(7036)
        if "sysmon" in " ".join(event.fields.values()).casefold()
    )
    if state == "stopped" or stopped_events:
        event = stopped_events[0] if stopped_events else None
        evidence = (
            (_direct_event(event, "Sysmon service stopped"),)
            if event
            else (
                EvidenceRef(
                    "fact",
                    "host",
                    "config.sysmon.service_state",
                    None,
                    "Sysmon service state",
                    "stopped",
                ),
            )
        )
        drafts.append(
            FindingDraft(
                "LAC-EV-009",
                "Sysmon telemetry was interrupted or disabled",
                __import__(
                    "lacuna.model.findings", fromlist=["FindingCategory"]
                ).FindingCategory.COVERAGE,
                Severity.HIGH,
                Confidence.HIGH,
                "Sysmon telemetry was stopped.",
                (
                    "Sysmon process, file, and registry context is unavailable "
                    "for the stopped interval."
                ),
                evidence,
                {"service_state": "stopped"},
                ("Benign service stop or upgrade.", "Service failure."),
                ("Check service history.", "Collect EDR telemetry."),
                ("T1562.001",),
                (),
                ("evtx-sysmon",),
                ("process_execution", "file_creation"),
                TrustEffect.SUPPRESSED,
                "sysmon:service",
            )
        )
    return tuple(drafts)


def _direct_event(event: object, label: str) -> EvidenceRef:
    return EvidenceRef(
        "event",
        event.source_id,
        event.record_uid or event.raw_ref,
        event.timestamp_utc,
        label,
        None,
    )


def _source_assessments(
    ctx: AnalysisContext, findings: tuple[Finding, ...]
) -> tuple[SourceAssessment, ...]:
    reasons_by_source: dict[str, set[str]] = {
        source_id: set() for source_id in ctx.bundle.manifest.sources
    }
    states: dict[str, str] = {source_id: "trusted" for source_id in reasons_by_source}
    for finding in findings:
        for source_id in finding.affected_sources:
            if source_id not in states:
                continue
            if (
                finding.finding_id in ("LAC-EV-001", "LAC-EV-003", "LAC-EV-009")
                and finding.trust_effect == TrustEffect.SUPPRESSED
            ):
                states[source_id] = "suppressed"
                reasons_by_source[source_id].add(
                    "clear_event:1102"
                    if finding.finding_id == "LAC-EV-001"
                    else "sysmon_interruption"
                )
            elif finding.trust_effect == TrustEffect.UNAVAILABLE:
                states[source_id] = "unavailable"
                reasons_by_source[source_id].add(
                    "parse_failure"
                    if finding.finding_id == "LAC-EV-013"
                    else "integrity_failure"
                    if finding.finding_id == "LAC-EV-014"
                    else "not_collected"
                )
            elif (
                finding.trust_effect == TrustEffect.DEGRADED and states[source_id] != "unavailable"
            ):
                if states[source_id] != "suppressed":
                    states[source_id] = "degraded"
                reasons_by_source[source_id].add(
                    {
                        "LAC-EV-002": "audit_policy_weakened",
                        "LAC-EV-004": "gap",
                        "LAC-EV-005": "retention_gap",
                        "LAC-EV-006": "clock_anomaly",
                        "LAC-EV-007": "process_gap",
                        "LAC-EV-008": "powershell_gap",
                        "LAC-EV-010": "cross_source_disagreement",
                        "LAC-EV-012": "channel_disabled",
                        "LAC-EV-013": "parse_failure",
                    }.get(finding.finding_id, "degraded")
                )
    assessments = []
    witness_active = int(ctx.facts.get("activity.executions_any") or 0) > 0
    for ref in sorted(ctx.bundle.manifest.sources, key=lambda item: item.id):
        source = ctx.ingested.sources.get(ref.id)
        events = source.stats.events if source else 0
        parse_errors = source.stats.parse_errors if source else 0
        state = states.get(ref.id, "trusted")
        reasons = tuple(sorted(reasons_by_source.get(ref.id, set())))
        if events == 0 and ref.id not in reasons_by_source and (state == "trusted"):
            if witness_active:
                state = "degraded"
                reasons = ("no_events_with_host_activity",)
            else:
                reasons = ("no_events_in_window",)
        assessments.append(
            SourceAssessment(
                ref.id,
                ref.kind,
                ref.channel,
                state,
                reasons,
                events,
                source.stats.first_utc if source else None,
                source.stats.last_utc if source else None,
                parse_errors,
            )
        )
    return tuple(assessments)


def analyze_bundle(
    bundle: LoadedBundle, ingested: IngestedBundle, *, options: AnalysisOptions
) -> AnalysisReport:
    if not isinstance(options.now_utc, datetime) or options.now_utc.tzinfo is None:
        raise AnalysisError("AnalysisOptions.now_utc must be timezone-aware")
    if options.gap_min_seconds < 0 or options.gap_median_factor < 0 or options.gap_min_events < 0:
        raise AnalysisError("invalid gap options")
    if options.max_findings_per_type < 1:
        raise AnalysisError("max_findings_per_type must be positive")
    window = resolve_window(bundle, ingested)
    facts, fact_warnings = build_facts(bundle, ingested, window)
    index = EventIndex.build(ingested.events)
    ctx = AnalysisContext(bundle, ingested, window, facts, index, options, fact_warnings)

    direct = analyze_integrity(bundle) if not bundle.verified else ()
    direct += analyze_clears(ctx) + analyze_audit(ctx) + analyze_service(ctx) + analyze_gaps(ctx)
    direct += analyze_clock(ctx) + analyze_readiness(ctx) + analyze_parse_failures(ctx)
    direct += analyze_execution_disagreement(ctx) + _direct_collection_findings(ctx)

    catalog = load_catalog(options.catalog_path)
    evaluations = evaluate_expectations(ctx, catalog)
    expectation_results = []
    expectation_drafts = []
    for result, drafts in evaluations:
        instance_ids = tuple(_instance_id(draft.finding_id, draft.dedupe_key) for draft in drafts)
        if drafts:
            instance_ids = tuple(instance_ids)
            expectation_results.append(
                type(result)(
                    result.id,
                    result.title,
                    result.status,
                    result.reason,
                    result.expected,
                    result.found,
                    instance_ids,
                )
            )
        else:
            expectation_results.append(result)
        expectation_drafts.extend(drafts)
    direct += tuple(expectation_drafts)
    findings = _dedupe(tuple(direct), options.max_findings_per_type)
    coverage_findings = tuple(findings)
    coverage = build_coverage(ctx, coverage_findings)
    assessments = _source_assessments(ctx, findings)

    severity_counts = {name: 0 for name in ("critical", "high", "medium", "low", "info")}
    state_counts = {name: 0 for name in ("trusted", "degraded", "suppressed", "unavailable")}
    for finding in findings:
        severity_counts[finding.severity.value] += 1
    for source in assessments:
        state_counts[source.state] += 1
    blind = tuple(item.capability for item in coverage if item.state in ("blind", "not_collected"))
    judgments = tuple(
        f"{finding.severity.value}: {finding.summary} ({finding.instance_id})"
        for finding in findings[:3]
    )
    summary = ReportSummary(
        len(bundle.manifest.sources), state_counts, len(findings), severity_counts, blind, judgments
    )
    warnings = tuple(ctx.warnings)
    method = {
        "catalog_version": catalog.version,
        "catalog_sha256": catalog.sha256,
        "options": {
            "gap_min_seconds": options.gap_min_seconds,
            "gap_median_factor": options.gap_median_factor,
            "gap_min_events": options.gap_min_events,
            "retention_slack_seconds": options.retention_slack_seconds,
            "clock_future_tolerance_seconds": options.clock_future_tolerance_seconds,
            "corroboration_tolerance_seconds": options.corroboration_tolerance_seconds,
            "min_unmatched_executions": options.min_unmatched_executions,
            "max_findings_per_type": options.max_findings_per_type,
        },
        "limits": {
            "max_source_bytes": options.limits.source_bytes,
            "max_events_total": options.limits.events_total,
        },
        "limitations": ("Heuristic rules; see docs/02-domain.md §15.",),
    }
    return AnalysisReport(
        "lacuna.report/1",
        "lacuna",
        __version__,
        options.now_utc,
        bundle.manifest.bundle_id,
        bundle.manifest_sha256,
        bundle.verified,
        window,
        bundle.manifest.host,
        summary,
        assessments,
        findings,
        tuple(expectation_results),
        coverage,
        method,
        warnings,
    )


# mypy: ignore-errors
