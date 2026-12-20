from datetime import datetime

from lacuna import __version__
from lacuna.analyze.base import AnalysisContext, AnalysisOptions
from lacuna.analyze.corroboration import (
    analyze_execution_disagreement,
    analyze_scheduled_task_correlation,
)
from lacuna.analyze.coverage import build_coverage
from lacuna.analyze.direct import (
    analyze_audit,
    analyze_clears,
    analyze_clock,
    analyze_event_limits,
    analyze_gaps,
    analyze_parse_failures,
    analyze_readiness,
    analyze_service,
)
from lacuna.analyze.expectations import evaluate_expectations, load_catalog
from lacuna.analyze.facts import build_facts, resolve_window
from lacuna.analyze.finalize import finalize_findings, finding_instance_id
from lacuna.analyze.findings_collection import build_collection_findings
from lacuna.analyze.integrity import analyze_integrity
from lacuna.analyze.inventory import assess_sources
from lacuna.errors import AnalysisError
from lacuna.model.bundle import LoadedBundle
from lacuna.model.events import EventIndex
from lacuna.model.findings import FindingDraft
from lacuna.model.ingest import IngestedBundle
from lacuna.model.report import AnalysisReport, ReportSummary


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
    direct += analyze_event_limits(ctx)
    direct += analyze_clock(ctx) + analyze_readiness(ctx) + analyze_parse_failures(ctx)
    direct += (
        analyze_execution_disagreement(ctx)
        + analyze_scheduled_task_correlation(ctx)
        + build_collection_findings(ctx)
    )

    catalog = load_catalog(options.catalog_path)
    evaluations = evaluate_expectations(ctx, catalog)
    expectation_results = []
    expectation_drafts: list[FindingDraft] = []
    for result, drafts in evaluations:
        instance_ids = tuple(
            finding_instance_id(draft.finding_id, draft.dedupe_key) for draft in drafts
        )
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
    findings = finalize_findings(tuple(direct), options.max_findings_per_type)
    coverage_findings = tuple(findings)
    coverage = build_coverage(ctx, coverage_findings)
    assessments = assess_sources(ctx, findings)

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
        "limitations": (
            "Heuristic rules; see the Domain model and limitations in the Lacuna handbook (§15).",
        ),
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
