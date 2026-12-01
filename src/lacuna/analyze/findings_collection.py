from lacuna.analyze.base import AnalysisContext
from lacuna.analyze.evidence import event_evidence
from lacuna.model.findings import (
    Confidence,
    EvidenceRef,
    FindingCategory,
    FindingDraft,
    Severity,
    TrustEffect,
)


def build_collection_findings(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts: list[FindingDraft] = []
    missing = tuple(ctx.bundle.manifest.collection.get("missing", []))
    executions = ctx.facts.get("activity.executions_4688")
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
                    FindingCategory.COLLECTION,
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
        and isinstance(executions, int)
        and executions > 0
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
                FindingCategory.COLLECTION,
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
            (event_evidence(event, "Sysmon service stopped"),)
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
                FindingCategory.COVERAGE,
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
