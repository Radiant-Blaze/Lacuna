from datetime import timedelta
from statistics import median

from lacuna.analyze.base import AnalysisContext
from lacuna.analyze.evidence import event_evidence as _event_ref
from lacuna.analyze.partial import source_event_limited
from lacuna.model.findings import (
    Confidence,
    EvidenceRef,
    FindingCategory,
    FindingDraft,
    Severity,
    TrustEffect,
)


def analyze_clears(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts = []
    for event in ctx.index.by_code(1102):
        channel = "Security"
        severity = Severity.CRITICAL
        evidence = (_event_ref(event, "Security 1102 log cleared"),)
        drafts.append(
            FindingDraft(
                "LAC-EV-001",
                "Security or system event log was cleared",
                FindingCategory.INTEGRITY,
                severity,
                Confidence.HIGH,
                f"The {channel} event log was cleared at {event.timestamp_utc.isoformat()}.",
                "A cleared log cannot support conclusions about the period it covered.",
                evidence,
                {"channel": channel},
                ("Authorized log maintenance.", "A backup or management script cleared logs."),
                ("Collect the same window from WEF, SIEM, EDR, or a backup.",),
                ("T1070.001",),
                (
                    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102",
                ),
                ("evtx-security",),
                ("log_integrity", "process_execution", "logon_activity"),
                TrustEffect.SUPPRESSED,
                f"{channel}:clear:{event.timestamp_utc.isoformat()}",
            )
        )
    for event in ctx.index.by_code(104):
        text = " ".join(str(v) for v in event.fields.values()).casefold()
        if "system" in text:
            channel = "System"
        elif "security" in text:
            channel = "Security"
        else:
            channel = "non-Security log"
        severity = Severity.CRITICAL if channel in ("Security", "System") else Severity.HIGH
        drafts.append(
            FindingDraft(
                "LAC-EV-001",
                "Security or system event log was cleared",
                FindingCategory.INTEGRITY,
                severity,
                Confidence.HIGH,
                f"The {channel} event log was cleared at {event.timestamp_utc.isoformat()}.",
                "The clear establishes a coverage interruption, not responsibility.",
                (_event_ref(event, "System 104 log cleared"),),
                {"channel": channel},
                ("Authorized log maintenance.", "A backup or management script cleared logs."),
                ("Collect the affected channel from WEF, SIEM, or backup.",),
                ("T1070.001",),
                (),
                ("evtx-system" if channel == "System" else "evtx-security",),
                ("log_integrity",),
                TrustEffect.SUPPRESSED,
                f"{channel}:clear:{event.timestamp_utc.isoformat()}",
            )
        )
    return tuple(drafts)


def analyze_audit(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts = []
    process_guid = "{0CCE922B-69AE-11D9-BED3-505054503030}"
    for event in ctx.index.by_code(4719):
        guid = event.fields.get("SubcategoryGuid") or event.fields.get("subcategoryguid") or ""
        changes = " ".join(str(v) for v in event.fields.values()).casefold()
        if "success removed" not in changes and "failure removed" not in changes:
            continue
        evidence = (_event_ref(event, "4719 audit policy change"),)
        subcategory = (
            "Process Creation"
            if guid.upper() == process_guid.upper()
            else "an auditing subcategory"
        )
        drafts.append(
            FindingDraft(
                "LAC-EV-002",
                "Audit policy was weakened or disabled",
                FindingCategory.CONFIGURATION,
                Severity.HIGH,
                Confidence.HIGH,
                (
                    f"Audit policy for {subcategory} was weakened "
                    f"at {event.timestamp_utc.isoformat()}."
                ),
                "The Security log may no longer show all affected activity.",
                evidence,
                {"subcategory_guid": guid, "time": event.timestamp_utc.isoformat()},
                (
                    "Planned GPO or hardening change.",
                    "The snapshot may differ from policy during the window.",
                ),
                ("Compare GPO baseline and 4719 history.", "Collect EDR or Sysmon telemetry."),
                ("T1562.002",),
                (),
                ("evtx-security", "auditpol"),
                ("process_execution", "logon_activity"),
                TrustEffect.DEGRADED,
                f"audit:{guid or subcategory}",
            )
        )
    audit = ctx.facts.get("config.audit.process_creation")
    sysmon_state = ctx.facts.get("config.sysmon.service_state")
    if (
        audit == "disabled"
        and sysmon_state != "running"
        and int(ctx.facts.get("activity.prefetch_executions") or 0) > 0
    ):
        evidence_ref = (
            EvidenceRef(
                "fact",
                "prefetch",
                "activity.prefetch_executions",
                ctx.window.start_utc,
                "Prefetch execution witnesses",
                str(ctx.facts.get("activity.prefetch_executions")),
            ),
        )
        drafts.append(
            FindingDraft(
                "LAC-EV-002",
                "Audit policy was weakened or disabled",
                FindingCategory.CONFIGURATION,
                Severity.HIGH,
                Confidence.MEDIUM,
                (
                    "Process Creation auditing is disabled and Sysmon is not running "
                    "despite Prefetch execution witnesses."
                ),
                "Primary process telemetry is not configured for the window.",
                evidence_ref,
                {"current_process_audit": "disabled"},
                (
                    "The snapshot may differ from policy during the window.",
                    "Prefetch may be stale.",
                ),
                ("Enable Process Creation auditing.", "Collect Sysmon or EDR."),
                ("T1562.002",),
                (),
                ("auditpol", "evtx-sysmon", "prefetch"),
                ("process_execution",),
                TrustEffect.DEGRADED,
                "audit:process_creation:disabled",
            )
        )
    return tuple(drafts)


def analyze_service(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts = []
    for event in ctx.index.by_code(1100):
        drafts.append(
            FindingDraft(
                "LAC-EV-003",
                "Event Log service was interrupted",
                FindingCategory.INTEGRITY,
                Severity.MEDIUM,
                Confidence.MEDIUM,
                f"The Windows Event Log service stopped at {event.timestamp_utc.isoformat()}.",
                "Events are not written while the service is stopped.",
                (_event_ref(event, "1100 service shutdown"),),
                {"service": "EventLog", "time": event.timestamp_utc.isoformat()},
                ("Normal shutdown or restart.", "Windows Update or planned maintenance."),
                (
                    "Collect System and Security around the interruption.",
                    "Check uptime and maintenance records.",
                ),
                ("T1562.002",),
                (),
                ("evtx-security", "evtx-system"),
                ("log_integrity",),
                TrustEffect.DEGRADED,
                f"eventlog:stopped:{event.timestamp_utc.isoformat()}",
            )
        )
    for code in (6006,):
        for event in ctx.index.by_code(code):
            drafts.append(
                FindingDraft(
                    "LAC-EV-003",
                    "Event Log service was interrupted",
                    FindingCategory.INTEGRITY,
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    f"The Windows Event Log service stopped at {event.timestamp_utc.isoformat()}.",
                    "Events are not written while the service is stopped.",
                    (_event_ref(event, "6006 service stopped"),),
                    {"service": "EventLog", "time": event.timestamp_utc.isoformat()},
                    ("Normal shutdown or restart.", "Windows Update or planned maintenance."),
                    (
                        "Check boot events and maintenance records.",
                        "Collect another continuity source.",
                    ),
                    ("T1562.002",),
                    (),
                    ("evtx-system",),
                    ("log_integrity",),
                    TrustEffect.DEGRADED,
                    f"eventlog:stopped:{event.timestamp_utc.isoformat()}",
                )
            )
    return tuple(drafts)


def analyze_gaps(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    if ctx.window.start_utc is None:
        return ()
    drafts = []
    witness_sources = (
        "evtx-security",
        "evtx-system",
        "evtx-sysmon",
        "evtx-powershell",
        "evtx-powershell-core",
    )
    for source_id in witness_sources:
        source = ctx.ingested.sources.get(source_id)
        if source is not None and source_event_limited(source):
            continue
        events = tuple(
            event
            for event in ctx.index.by_source(source_id)
            if ctx.window.start_utc <= event.timestamp_utc <= ctx.window.end_utc
        )
        events = (
            tuple(
                event
                for event in events
                if event.timestamp_utc
                <= ctx.ingested.sources[source_id].ref.collected_utc
                + timedelta(seconds=ctx.options.clock_future_tolerance_seconds)
            )
            if source_id in ctx.ingested.sources
            else ()
        )
        if len(events) < ctx.options.gap_min_events:
            continue
        deltas = [
            (right.timestamp_utc - left.timestamp_utc).total_seconds()
            for left, right in zip(events, events[1:], strict=False)
        ]
        deltas = [delta for delta in deltas if delta > 0]
        if not deltas:
            continue
        median_delta = median(deltas)
        for left, right in zip(events, events[1:], strict=False):
            duration = (right.timestamp_utc - left.timestamp_utc).total_seconds()
            witnesses = tuple(
                event
                for event in ctx.index.between(
                    left.timestamp_utc, right.timestamp_utc, exclude_source=source_id
                )
                if event.source_id in witness_sources
            )
            if (
                duration < ctx.options.gap_min_seconds
                or duration < ctx.options.gap_median_factor * median_delta
                or not witnesses
            ):
                continue
            if ctx.facts.get(f"source.{source_id}.suppressed") is True:
                continue
            severity = (
                Severity.HIGH if duration >= 86400 and len(witnesses) >= 10 else Severity.MEDIUM
            )
            evidence = (
                (_event_ref(left, "boundary before gap"),)
                + (_event_ref(right, "boundary after gap"),)
                + tuple(_event_ref(w, "witness activity") for w in witnesses[:3])
            )
            drafts.append(
                FindingDraft(
                    "LAC-EV-004",
                    "Unexplained telemetry gap",
                    FindingCategory.COVERAGE,
                    severity,
                    Confidence.MEDIUM,
                    (
                        f"No {source_id} events were recorded between "
                        f"{left.timestamp_utc.isoformat()} and {right.timestamp_utc.isoformat()}."
                    ),
                    "The interval is not safely interpretable from this source alone.",
                    evidence,
                    {
                        "duration_seconds": str(int(duration)),
                        "median_delta_seconds": str(int(median_delta)),
                        "witness_count": str(len(witnesses)),
                    },
                    (
                        "Idle host or low activity.",
                        "Log rotation or collection exclusion.",
                        "Clock skew.",
                    ),
                    ("Compare EDR and network sources.", "Check channel state and service events."),
                    ("T1070",),
                    (),
                    (source_id,),
                    ("log_integrity",),
                    TrustEffect.DEGRADED,
                    f"{source_id}:gap:{left.timestamp_utc.isoformat()}:{right.timestamp_utc.isoformat()}",
                )
            )
    return tuple(drafts)


def analyze_clock(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts = []
    for source_id in sorted(ctx.ingested.sources):
        source = ctx.ingested.sources[source_id]
        anomalous = tuple(
            event
            for event in source.events
            if event.timestamp_utc
            > source.ref.collected_utc
            + timedelta(seconds=ctx.options.clock_future_tolerance_seconds)
        )
        if not anomalous:
            continue
        offsets = [
            (event.timestamp_utc - source.ref.collected_utc).total_seconds() for event in anomalous
        ]
        max_offset = max(offsets)
        severity = Severity.MEDIUM if max_offset > 3600 else Severity.LOW
        confidence = Confidence.HIGH if max_offset > 3600 else Confidence.MEDIUM
        evidence = tuple(
            _event_ref(event, f"{source_id} future timestamp") for event in anomalous[:5]
        )
        drafts.append(
            FindingDraft(
                "LAC-EV-006",
                "Event timestamps are inconsistent with collection time",
                FindingCategory.INTEGRITY,
                severity,
                confidence,
                (
                    f"{len(anomalous)} {source_id} events have timestamps after collection time; "
                    f"the largest offset is {int(max_offset)} seconds."
                ),
                "Time ordering and gap calculations are unreliable.",
                evidence,
                {
                    "count": str(len(anomalous)),
                    "max_offset_seconds": str(int(max_offset)),
                    "collection_time": source.ref.collected_utc.isoformat(),
                },
                (
                    "VM snapshot or clock skew.",
                    "Collector clock or timezone bug.",
                    "Timestamp manipulation.",
                ),
                ("Compare with an independent clock.", "Check VM snapshot and timezone."),
                ("T1070.006",),
                (),
                (source_id,),
                ("timestamp_trust",),
                TrustEffect.DEGRADED,
                f"{source_id}:clock",
            )
        )
    return tuple(drafts)


def analyze_readiness(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts = []
    channels = {
        "Security": ("source.evtx-security.present",),
        "System": ("source.evtx-system.present",),
        "Microsoft-Windows-Sysmon/Operational": ("source.evtx-sysmon.present",),
        "Microsoft-Windows-PowerShell/Operational": ("source.evtx-powershell.present",),
        "PowerShellCore/Operational": ("source.evtx-powershell-core.present",),
        "Microsoft-Windows-Windows Defender/Operational": ("source.evtx-defender.present",),
    }
    for channel in sorted(channels):
        slug = channel.lower().replace("microsoft-windows-", "")
        slug = slug.replace("/", "_").replace("-", "_")
        enabled = ctx.facts.get(f"config.channel.{slug}.enabled")
        alias = {
            "Microsoft-Windows-Sysmon/Operational": "config.channel.sysmon_operational.enabled",
            "Microsoft-Windows-PowerShell/Operational": "config.channel.powershell_operational.enabled",  # noqa: E501
            "PowerShellCore/Operational": "config.channel.powershell_core_operational.enabled",
        }.get(channel)
        if alias:
            enabled = ctx.facts.get(alias)
        if enabled is False:
            evidence = (
                EvidenceRef(
                    "fact",
                    "channels",
                    f"config.channel.{channel}",
                    None,
                    f"{channel} disabled",
                    "false",
                ),
            )
            drafts.append(
                FindingDraft(
                    "LAC-EV-012",
                    "Evidence channel is disabled or undersized",
                    FindingCategory.CONFIGURATION,
                    Severity.MEDIUM,
                    Confidence.HIGH,
                    f"At collection time, {channel} was disabled.",
                    "A disabled channel may not retain the evidence needed for the investigation.",
                    evidence,
                    {"channel": channel, "state": "disabled"},
                    ("Deliberate policy or test host.", "State changed after the window."),
                    ("Review channel configuration.", "Enable and re-collect if authorized."),
                    ("T1562.002",),
                    (),
                    (),
                    ("log_integrity",),
                    TrustEffect.DEGRADED,
                    f"{channel}:readiness:disabled",
                )
            )
    for channel in ("Security", "System"):
        size = ctx.facts.get(f"config.channel.{channel.casefold()}.maximum_size_bytes")
        if isinstance(size, int) and size < 20 * 1024 * 1024:
            evidence = (
                EvidenceRef(
                    "fact",
                    "channels",
                    f"config.channel.{channel.casefold()}.maximum_size_bytes",
                    None,
                    f"{channel} maximum size",
                    "low",
                ),
            )
            drafts.append(
                FindingDraft(
                    "LAC-EV-012",
                    "Evidence channel is disabled or undersized",
                    FindingCategory.CONFIGURATION,
                    Severity.LOW,
                    Confidence.HIGH,
                    f"At collection time, {channel} maximum size was {size} bytes.",
                    "A small channel may rotate more quickly.",
                    evidence,
                    {"channel": channel, "maximum_size_bytes": str(size)},
                    ("Resource constraints or deliberate policy."),
                    ("Review retention and increase size if authorized."),
                    ("T1562.001",),
                    (),
                    (),
                    ("log_integrity",),
                    TrustEffect.DEGRADED,
                    f"{channel}:readiness:undersized",
                )
            )
    return tuple(drafts)


def analyze_parse_failures(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts = []
    for source_id in sorted(ctx.ingested.sources):
        source = ctx.ingested.sources[source_id]
        if source.stats.parse_errors <= 0 and not any(
            w.severity == "error" for w in source.warnings
        ):
            continue
        severity = (
            Severity.HIGH if source_id in ("evtx-security", "evtx-system") else Severity.MEDIUM
        )
        first_warning = next(
            (w for w in source.warnings if w.severity in ("warning", "error")), None
        )
        message = first_warning.message if first_warning else "parser reported skipped records"
        evidence = (
            EvidenceRef(
                "source",
                source_id,
                source.ref.path,
                None,
                f"{source_id} parse warning",
                message[:300],
            ),
        )
        drafts.append(
            FindingDraft(
                "LAC-EV-013",
                "Evidence source could not be parsed",
                FindingCategory.COLLECTION,
                severity,
                Confidence.HIGH,
                (
                    f"{source_id} could not be fully parsed: {message}. "
                    f"{source.stats.parse_errors} records were skipped."
                ),
                "A partial source changes the trust assessment.",
                evidence,
                {
                    "parse_errors": str(source.stats.parse_errors),
                    "events": str(source.stats.events),
                    "path": source.ref.path,
                },
                (
                    "Truncated export.",
                    "Wrong encoding or unsupported event version.",
                    "Collector or transfer issue.",
                ),
                ("Re-export the source.", "Validate file independently."),
                (),
                (),
                (source_id,),
                ("source-specific",),
                TrustEffect.UNAVAILABLE if source.stats.events == 0 else TrustEffect.DEGRADED,
                f"{source_id}:parse",
            )
        )
    return tuple(drafts)


def analyze_event_limits(ctx: AnalysisContext) -> tuple[FindingDraft, ...]:
    drafts = []
    for source_id, source in sorted(ctx.ingested.sources.items()):
        if not source_event_limited(source):
            continue
        warnings = [
            warning
            for warning in source.warnings
            if warning.code in {"event_limit", "collection_limit"}
        ]
        message = "; ".join(sorted({warning.message for warning in warnings}))
        channel = (source.ref.channel or "").casefold()
        if channel == "security":
            capabilities = ("log_integrity", "logon_activity", "process_execution")
        elif channel == "system":
            capabilities = ("log_integrity", "service_installation")
        elif "powershell" in channel:
            capabilities = ("powershell_execution",)
        elif "sysmon" in channel:
            capabilities = ("file_creation", "process_execution")
        else:
            capabilities = ("source-specific",)
        severity = Severity.HIGH if channel in {"security", "system"} else Severity.MEDIUM
        drafts.append(
            FindingDraft(
                "LAC-EV-015",
                "Event source reached a collection or analysis limit",
                FindingCategory.COLLECTION,
                severity,
                Confidence.HIGH,
                (
                    f"{source_id} retained {source.stats.events} events but reached a "
                    f"configured limit: {message}. Events may be omitted."
                ),
                "A bounded event source cannot establish that unretained activity was absent.",
                (
                    EvidenceRef(
                        "source",
                        source_id,
                        source.ref.path,
                        None,
                        f"{source_id} event limit",
                        message[:300],
                    ),
                ),
                {
                    "retained_events": str(source.stats.events),
                    "limit_warnings": str(len(warnings)),
                },
                (
                    "A legitimately high-volume channel reached the configured bound.",
                    "The collector or analysis limit was intentionally conservative.",
                ),
                (
                    "Recollect a narrower time window or raise the applicable limit.",
                    "Use independent telemetry before interpreting missing events.",
                ),
                (),
                (),
                (source_id,),
                capabilities,
                TrustEffect.DEGRADED,
                f"{source_id}:event-limit",
            )
        )
    return tuple(drafts)


# mypy: ignore-errors
