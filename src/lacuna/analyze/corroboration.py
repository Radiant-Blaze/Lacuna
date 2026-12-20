from datetime import timedelta

from lacuna.analyze.base import AnalysisContext
from lacuna.analyze.partial import source_event_limited
from lacuna.model.events import EvidenceEvent
from lacuna.model.findings import (
    Confidence,
    EvidenceRef,
    FindingCategory,
    FindingDraft,
    Severity,
    TrustEffect,
)


def _basename(event: EvidenceEvent) -> str:
    fields = {key.casefold(): value for key, value in event.fields.items()}
    image = fields.get("image") or fields.get("newprocessname") or fields.get("processname") or ""
    return image.strip('"').replace("\\", "/").rsplit("/", 1)[-1].casefold()


def _user(event: EvidenceEvent) -> str:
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


def _action_basename(event: EvidenceEvent) -> str:
    fields = {key.casefold(): value for key, value in event.fields.items()}
    action = fields.get("actionname") or fields.get("taskaction") or ""
    return action.strip('"').replace("\\", "/").rsplit("/", 1)[-1].casefold()


def _dedupe_task_events(events: tuple[EvidenceEvent, ...]) -> tuple[EvidenceEvent, ...]:
    unique: dict[tuple[object, ...], EvidenceEvent] = {}
    for event in sorted(events, key=lambda item: (item.timestamp_utc, item.record_uid)):
        key = (event.timestamp_utc, _action_basename(event))
        unique.setdefault(key, event)
    return tuple(unique.values())


def analyze_scheduled_task_correlation(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    task_source = ctx.ingested.sources.get("evtx-task-scheduler")
    if (
        task_source is None
        or source_event_limited(task_source)
        or task_source.stats.parse_errors > 0
    ):
        return ()
    tasks = _dedupe_task_events(
        tuple(
            event for event in ctx.index.by_source("evtx-task-scheduler") if event.event_code == 200
        )
    )
    if not tasks:
        return ()

    process_events: list[EvidenceEvent] = []
    for source_id in ("evtx-sysmon", "evtx-security"):
        source = ctx.ingested.sources.get(source_id)
        if source is None:
            continue
        if source_event_limited(source) or source.stats.parse_errors > 0:
            return ()
        process_events.extend(
            event
            for event in ctx.index.by_source(source_id)
            if (source_id == "evtx-sysmon" and event.event_code == 1)
            or (source_id == "evtx-security" and event.event_code == 4688)
        )
    if len(process_events) == 0:
        return ()
    processes = tuple(process_events)
    tolerance = timedelta(seconds=ctx.options.corroboration_tolerance_seconds)
    matched = 0
    unmatched = []
    for task in tasks:
        action = _action_basename(task)
        if not action:
            continue
        if any(
            abs(task.timestamp_utc - process.timestamp_utc) <= tolerance
            and action == _basename(process)
            for process in processes
        ):
            matched += 1
        else:
            unmatched.append(task)
    if len(unmatched) < ctx.options.min_unmatched_executions:
        return ()

    evidence = tuple(
        EvidenceRef(
            "event",
            event.source_id,
            event.record_uid or event.raw_ref,
            event.timestamp_utc,
            f"Task Scheduler {event.event_code} action start",
            None,
        )
        for event in unmatched[:5]
    )
    return (
        FindingDraft(
            "LAC-EV-010",
            "Scheduled-task execution evidence disagrees across sources",
            FindingCategory.CORROBORATION,
            Severity.MEDIUM,
            Confidence.MEDIUM,
            (
                f"{len(unmatched)} Task Scheduler action-start events have no matching "
                "process-creation event within "
                f"+/-{ctx.options.corroboration_tolerance_seconds} seconds."
            ),
            "Task Scheduler and process evidence do not broadly agree for the window.",
            evidence,
            {
                "matched": str(matched),
                "unmatched": str(len(unmatched)),
                "tolerance_seconds": str(ctx.options.corroboration_tolerance_seconds),
            },
            (
                "Clock skew.",
                "Task action or executable-name normalization differs.",
                "Process sources are missing, filtered, or only sample selected activity.",
                "The Task Scheduler record may describe an action that did not launch.",
            ),
            (
                "Compare task names and executable paths.",
                "Check source clocks and collection windows.",
                "Collect process-creation telemetry for the same interval.",
            ),
            (),
            (),
            ("evtx-task-scheduler", "evtx-sysmon", "evtx-security"),
            ("process_execution", "scheduled_task"),
            TrustEffect.DEGRADED,
            "execution-mismatch:task-scheduler-process",
        ),
    )
