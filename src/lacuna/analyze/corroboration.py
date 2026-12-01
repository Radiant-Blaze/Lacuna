from datetime import timedelta

from lacuna.analyze.base import AnalysisContext
from lacuna.analyze.partial import source_event_limited
from lacuna.model.findings import (
    Confidence,
    EvidenceRef,
    FindingCategory,
    FindingDraft,
    Severity,
    TrustEffect,
)


def _basename(event: object) -> str:
    fields = {key.casefold(): value for key, value in event.fields.items()}
    image = fields.get("image") or fields.get("newprocessname") or fields.get("processname") or ""
    return image.strip('"').replace("\\", "/").rsplit("/", 1)[-1].casefold()


def _user(event: object) -> str:
    fields = {key.casefold(): value for key, value in event.fields.items()}
    return (
        fields.get("targetusername") or fields.get("subjectusername") or fields.get("user") or ""
    ).casefold()


def analyze_execution_disagreement(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    sysmon = tuple(event for event in ctx.index.by_source("evtx-sysmon") if event.event_code == 1)
    security = tuple(
        event for event in ctx.index.by_source("evtx-security") if event.event_code == 4688
    )
    if ctx.facts.get("source.evtx-security.suppressed") is True:
        return ()
    if any(
        source is not None and source_event_limited(source)
        for source in (
            ctx.ingested.sources.get("evtx-sysmon"),
            ctx.ingested.sources.get("evtx-security"),
        )
    ):
        return ()
    if ctx.facts.get("config.audit.process_creation") != "enabled" or not security:
        return ()
    matched = 0
    unmatched = []
    tolerance = timedelta(seconds=ctx.options.corroboration_tolerance_seconds)
    for left in sysmon:
        found = False
        for right in security:
            if abs(left.timestamp_utc - right.timestamp_utc) <= tolerance and _basename(
                left
            ) == _basename(right):
                left_user, right_user = _user(left), _user(right)
                if not left_user or not right_user or left_user == right_user:
                    found = True
                    break
        if found:
            matched += 1
        else:
            unmatched.append(left)
    if len(unmatched) < ctx.options.min_unmatched_executions:
        return ()
    evidence = tuple(
        EvidenceRef(
            "event",
            event.source_id,
            event.record_uid or event.raw_ref,
            event.timestamp_utc,
            f"Sysmon {event.event_code} unmatched execution",
            None,
        )
        for event in unmatched[:5]
    )
    return (
        FindingDraft(
            "LAC-EV-010",
            "Execution evidence disagrees across sources",
            FindingCategory.CORROBORATION,
            Severity.MEDIUM,
            Confidence.MEDIUM,
            (
                f"{len(unmatched)} Sysmon process-creation events have no matching Security "
                f"4688 event within ±{ctx.options.corroboration_tolerance_seconds} seconds."
            ),
            "The independent process sources do not broadly agree for the window.",
            evidence,
            {
                "matched": str(matched),
                "unmatched": str(len(unmatched)),
                "tolerance_seconds": str(ctx.options.corroboration_tolerance_seconds),
            },
            (
                "Clock skew.",
                "PID reuse or image-name normalization.",
                "Short-lived processes captured by only one source.",
                "Filtering or partial parsing.",
            ),
            ("Compare command lines and PIDs.", "Check source clocks.", "Collect EDR telemetry."),
            ("T1059",),
            (),
            ("evtx-security", "evtx-sysmon"),
            ("process_execution",),
            TrustEffect.DEGRADED,
            "execution-mismatch:security-sysmon",
        ),
    )


# mypy: ignore-errors
