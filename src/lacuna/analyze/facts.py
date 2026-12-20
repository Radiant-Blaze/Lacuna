from collections.abc import Mapping
from datetime import timedelta
from pathlib import PurePath

from lacuna.model.bundle import LoadedBundle
from lacuna.model.events import EvidenceEvent, TimeWindow
from lacuna.model.facts import FactStore, FactValue, merge_facts
from lacuna.model.ingest import IngestedBundle

CONTINUITY_SOURCE_IDS = (
    "evtx-security",
    "evtx-system",
    "evtx-sysmon",
    "evtx-powershell",
    "evtx-powershell-core",
)


def is_eventlog_service_stopped(event: EvidenceEvent) -> bool:
    if event.event_code != 7036:
        return False
    fields = {key.casefold(): value.strip().casefold() for key, value in event.fields.items()}
    service = (
        fields.get("param1")
        or fields.get("servicename")
        or fields.get("service_name")
        or fields.get("service")
    )
    state = (
        fields.get("param2")
        or fields.get("state")
        or fields.get("servicestate")
        or fields.get("service_state")
    )
    return service in {"eventlog", "windows event log"} and state == "stopped"


def resolve_window(bundle: LoadedBundle, ingested: IngestedBundle) -> TimeWindow:
    if bundle.manifest.window is not None:
        return bundle.manifest.window
    if ingested.events:
        times = tuple(event.timestamp_utc for event in ingested.events)
        return TimeWindow(min(times), max(times), False)
    return TimeWindow(None, None, False)


def _in_window(event: EvidenceEvent, window: TimeWindow) -> bool:
    return (
        window.start_utc is None
        or window.end_utc is None
        or (window.start_utc <= event.timestamp_utc <= window.end_utc)
    )


def _basename(value: str) -> str:
    return PurePath(value.replace("\\", "/")).name.lower().strip('"')


def build_facts(
    bundle: LoadedBundle, ingested: IngestedBundle, window: TimeWindow
) -> tuple[FactStore, tuple[str, ...]]:
    warnings: list[str] = []
    parser_items: list[tuple[str, int, Mapping[str, FactValue]]] = []
    for source_id in sorted(ingested.sources):
        source = ingested.sources[source_id]
        priority = (
            10 if source.ref.kind in {"evtx_xml", "file_listing_json", "jsonl_events"} else 20
        )
        parser_items.append((source_id, priority, source.facts))

    merged: dict[str, FactValue] = dict(merge_facts(tuple(parser_items)).as_dict())
    events = tuple(event for event in ingested.events if _in_window(event, window))

    collected_by_source = {ref.id: ref.collected_utc for ref in bundle.manifest.sources}
    normal_events = tuple(
        event
        for event in events
        if event.timestamp_utc
        <= collected_by_source.get(event.source_id, bundle.manifest.created_utc)
        + timedelta(seconds=300)
    )
    for ref in sorted(bundle.manifest.sources, key=lambda item: item.id):
        ingested_source = ingested.sources.get(ref.id)
        source_events = tuple(
            event
            for event in (ingested_source.events if ingested_source else ())
            if _in_window(event, window)
        )
        merged[f"source.{ref.id}.present"] = ingested_source is not None
        merged[f"source.{ref.id}.kind"] = ref.kind
        merged[f"source.{ref.id}.events"] = len(source_events)
        merged[f"source.{ref.id}.artifacts"] = (
            len(ingested_source.artifacts) if ingested_source else 0
        )
        merged[f"source.{ref.id}.first_utc"] = min(
            (event.timestamp_utc for event in source_events), default=None
        )
        merged[f"source.{ref.id}.last_utc"] = max(
            (event.timestamp_utc for event in source_events), default=None
        )
        merged[f"source.{ref.id}.parse_errors"] = (
            ingested_source.stats.parse_errors if ingested_source else 0
        )
        merged[f"source.{ref.id}.suppressed"] = False
        merged[f"source.{ref.id}.suppression_reason"] = "none"
        merged[f"source.{ref.id}.channel"] = ref.channel

    def suppress(source_id: str, reason: str) -> None:
        if f"source.{source_id}.suppressed" not in merged:
            return
        merged[f"source.{source_id}.suppressed"] = True
        merged[f"source.{source_id}.suppression_reason"] = reason

    for event in normal_events:
        code = event.event_code
        text = " ".join(event.fields.values()).casefold()
        if code == 1102:
            suppress("evtx-security", "clear_1102")
        elif code == 104:
            if "system" in text:
                suppress("evtx-system", "clear_104")
            else:
                for source_id, source in ingested.sources.items():
                    if source.ref.channel and source.ref.channel.casefold() in text:
                        suppress(source_id, "clear_104")
        elif code in (1100, 6006) or is_eventlog_service_stopped(event):
            suppress("evtx-security", "service_stop")
            suppress("evtx-system", "service_stop")
        elif code == 4 and "sysmon" in (event.channel or "").casefold() and "stop" in text:
            suppress("evtx-sysmon", "sysmon_stop")

    sysmon_exec = tuple(
        event
        for event in normal_events
        if event.source_id == "evtx-sysmon" and event.event_code == 1
    )
    sec_exec = tuple(
        event
        for event in normal_events
        if event.source_id == "evtx-security" and event.event_code == 4688
    )

    def invocation_count(name: str) -> int:
        count = 0
        for event in sysmon_exec + sec_exec:
            fields = {key.casefold(): value for key, value in event.fields.items()}
            image = (
                fields.get("image")
                or fields.get("newprocessname")
                or fields.get("processname")
                or ""
            )
            if _basename(image) == name:
                count += 1
        return count

    winps = tuple(
        event
        for event in normal_events
        if event.channel
        and event.channel.casefold() == "microsoft-windows-powershell/operational"
        and event.event_code == 4104
    )
    coreps = tuple(
        event
        for event in normal_events
        if event.channel
        and event.channel.casefold() == "powershellcore/operational"
        and event.event_code == 4104
    )
    sysmon_other = tuple(
        event
        for event in normal_events
        if event.source_id == "evtx-sysmon" and event.event_code not in (None, 1)
    )
    continuity_times = [
        event.timestamp_utc for event in normal_events if event.source_id in CONTINUITY_SOURCE_IDS
    ]
    prefetch = sum(
        1
        for artifact in ingested.artifacts
        if artifact.source_id == "prefetch"
        and artifact.timestamp_utc is not None
        and (window.start_utc is None or artifact.timestamp_utc >= window.start_utc)
        and (window.end_utc is None or artifact.timestamp_utc <= window.end_utc)
    )
    merged["activity.executions_sysmon"] = len(sysmon_exec)
    merged["activity.executions_4688"] = len(sec_exec)
    merged["activity.executions_any"] = len(sysmon_exec) + len(sec_exec)
    merged["activity.prefetch_executions"] = prefetch
    merged["activity.winps_invocations"] = invocation_count("powershell.exe")
    merged["activity.core_invocations"] = invocation_count("pwsh.exe")
    merged["activity.ps_4104_winps"] = len(winps)
    merged["activity.ps_4104_core"] = len(coreps)
    merged["activity.sysmon_other_events"] = len(sysmon_other)
    merged["activity.clear_events"] = sum(
        event.event_code in (1102, 104) for event in normal_events
    )
    merged["activity.audit_changes"] = sum(event.event_code == 4719 for event in normal_events)
    merged["activity.service_interruptions"] = sum(
        event.event_code in (1100, 6006, 7036, 7040) for event in normal_events
    )
    merged["activity.sysmon_config_changes"] = sum(
        event.source_id == "evtx-sysmon" and event.event_code == 16 for event in normal_events
    )
    merged["activity.earliest_utc"] = min(continuity_times, default=None)
    merged["activity.latest_utc"] = max(continuity_times, default=None)
    merged["activity.host_last_utc"] = merged["activity.latest_utc"]
    merged["bundle.verified"] = bundle.verified
    merged["bundle.sources_total"] = len(bundle.manifest.sources)
    merged["bundle.window_explicit"] = window.explicit
    if window.start_utc is not None:
        merged["window.start_utc"] = window.start_utc
        merged["window.end_utc"] = window.end_utc

    derived_items = tuple(("derived:" + key, 100, {key: value}) for key, value in merged.items())
    final = merge_facts(tuple(parser_items) + derived_items)
    if bundle.manifest.window is None:
        warnings.append("window_inferred")
    return final, tuple(warnings)
