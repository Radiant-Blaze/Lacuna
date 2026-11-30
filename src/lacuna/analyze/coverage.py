from lacuna.analyze.base import AnalysisContext
from lacuna.model.report import CoverageItem

CAPABILITIES = (
    "process_execution",
    "powershell_execution",
    "logon_activity",
    "service_installation",
    "log_integrity",
    "file_creation",
)


def build_coverage(ctx: AnalysisContext, findings: tuple[object, ...]) -> tuple[CoverageItem, ...]:
    limits: dict[str, tuple[str, ...]] = {name: () for name in CAPABILITIES}
    for finding in findings:
        for capability in getattr(finding, "affected_capabilities", ()):
            limits[capability] = tuple(
                sorted(set(limits.get(capability, ())) | {getattr(finding, "instance_id", "")})
            )

    process_observed = (
        int(ctx.facts.get("activity.executions_any") or 0) > 0
        or int(ctx.facts.get("activity.prefetch_executions") or 0) > 0
    )
    process_state = (
        "observed"
        if process_observed and not ctx.facts.get("source.evtx-security.suppressed")
        else ("blind" if not process_observed else "partial")
    )
    ps_observed = (
        int(ctx.facts.get("activity.ps_4104_winps") or 0) > 0
        or int(ctx.facts.get("activity.ps_4104_core") or 0) > 0
    )
    ps_state = "observed" if ps_observed else "blind"
    security_present = ctx.facts.get("source.evtx-security.present") is True
    logon_state = (
        "observed"
        if security_present and ctx.index.count(channel="Security", event_code=4624) > 0
        else ("partial" if security_present else "not_collected")
    )
    service_observed = (
        ctx.index.count(channel="System", event_code=7045) > 0
        or ctx.index.count(channel="Security", event_code=4697) > 0
    )
    service_state = (
        "observed"
        if service_observed
        else "not_collected"
        if not ctx.facts.get("source.evtx-system.present")
        else "blind"
    )
    log_integrity = (
        "observed"
        if security_present or ctx.facts.get("source.evtx-system.present") is True
        else "blind"
    )
    sysmon_present = ctx.facts.get("source.evtx-sysmon.present") is True
    file_state = (
        "observed"
        if sysmon_present and int(ctx.facts.get("activity.sysmon_other_events") or 0) > 0
        else ("not_collected" if not sysmon_present else "blind")
    )
    data = (
        (
            "process_execution",
            process_state,
            ("evtx-security", "evtx-sysmon", "prefetch"),
            ("T1059",),
        ),
        (
            "powershell_execution",
            ps_state,
            ("evtx-powershell", "evtx-powershell-core"),
            ("T1059.001",),
        ),
        ("logon_activity", logon_state, ("evtx-security",), ("T1078",)),
        ("service_installation", service_state, ("evtx-system", "evtx-security"), ("T1543",)),
        ("log_integrity", log_integrity, ("evtx-security", "evtx-system"), ("T1070",)),
        ("file_creation", file_state, ("evtx-sysmon",), ("T1105",)),
    )
    return tuple(
        CoverageItem(
            name,
            state,
            tuple(
                source
                for source in sources
                if ctx.facts.get(f"source.{source}.present") is not None
            ),
            tuple(filter(None, limits[name])),
            techniques,
        )
        for name, state, sources, techniques in data
    )


# mypy: ignore-errors
