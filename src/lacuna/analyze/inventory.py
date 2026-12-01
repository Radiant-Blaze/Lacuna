from lacuna.analyze.base import AnalysisContext
from lacuna.model.findings import Finding, TrustEffect
from lacuna.model.report import SourceAssessment


def assess_sources(
    ctx: AnalysisContext, findings: tuple[Finding, ...]
) -> tuple[SourceAssessment, ...]:
    reasons_by_source: dict[str, set[str]] = {
        source.id: set() for source in ctx.bundle.manifest.sources
    }
    states: dict[str, str] = {source_id: "trusted" for source_id in reasons_by_source}
    event_codes_by_ref = {
        (event.source_id, event.record_uid or event.raw_ref): event.event_code
        for event in ctx.ingested.events
    }
    for finding in findings:
        for source_id in finding.affected_sources:
            if source_id not in states:
                continue
            if (
                finding.finding_id in ("LAC-EV-001", "LAC-EV-003", "LAC-EV-009")
                and finding.trust_effect == TrustEffect.SUPPRESSED
            ):
                states[source_id] = "suppressed"
                if finding.finding_id == "LAC-EV-001":
                    clear_codes = {
                        event_codes_by_ref[(evidence.source_id, evidence.ref)]
                        for evidence in finding.evidence
                        if evidence.kind == "event"
                        and evidence.source_id == source_id
                        and (evidence.source_id, evidence.ref) in event_codes_by_ref
                    }
                    reasons_by_source[source_id].update(
                        f"clear_event:{code}" for code in clear_codes if code in (104, 1102)
                    )
                else:
                    reasons_by_source[source_id].add(
                        "service_interruption"
                        if finding.finding_id == "LAC-EV-003"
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
                        "LAC-EV-003": "service_interruption",
                        "LAC-EV-004": "gap",
                        "LAC-EV-005": "retention_gap",
                        "LAC-EV-006": "clock_anomaly",
                        "LAC-EV-007": "process_gap",
                        "LAC-EV-008": "powershell_gap",
                        "LAC-EV-010": "cross_source_disagreement",
                        "LAC-EV-012": "channel_disabled",
                        "LAC-EV-013": "parse_failure",
                        "LAC-EV-015": "event_limit_reached",
                    }.get(finding.finding_id, "degraded")
                )
    assessments = []
    executions = ctx.facts.get("activity.executions_any")
    witness_active = isinstance(executions, int) and executions > 0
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
