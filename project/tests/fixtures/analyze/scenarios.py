"""Small deterministic bundle scenarios for finding contract tests."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fixtures.builders import (
    AuditRow,
    BundleBuilder,
    ChannelSpec,
    EventSpec,
    FileSpec,
    make_event,
)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
START = datetime(2026, 11, 23, 0, 0, tzinfo=UTC)
END = datetime(2026, 11, 30, 0, 0, tzinfo=UTC)
PROCESS_GUID = "{0CCE922B-69AE-11D9-BED3-505054503030}"


def _event(hour: int, code: int, channel: str, **fields: str) -> EventSpec:
    return make_event(
        datetime(2026, 11, 29, tzinfo=UTC) + timedelta(hours=hour),
        code,
        channel,
        fields=fields,
    )


def finding_scenario(
    root: Path,
    finding_id: str,
    *,
    negative: bool = False,
    suppressed: bool = False,
    service_event_code: int = 1100,
    service_name: str = "Windows Event Log",
    service_state: str = "stopped",
) -> Path:
    """Create a minimal synthetic bundle exercising one finding trigger."""
    builder = BundleBuilder(
        root,
        bundle_id=f"scenario-{finding_id}-{int(negative)}",
        created_utc=NOW,
        window=(START, END),
    )
    sec: list[EventSpec] = []
    system: list[EventSpec] = []
    sysmon: list[EventSpec] = []
    powershell: list[EventSpec] = []
    channels: list[ChannelSpec] = [
        ChannelSpec(name, max_size_bytes=67_108_864, last_write_utc=END)
        for name in (
            "Security",
            "System",
            "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-PowerShell/Operational",
        )
    ]
    services = [{"name": "Sysmon64", "state": "Running", "start_mode": "Automatic"}]
    powershell_config = {
        "winps": {"script_block_logging": True},
        "core": {"script_block_logging": False},
    }
    audit = [AuditRow("Process Creation", PROCESS_GUID, "Success and Failure")]
    prefetch: list[FileSpec] = []

    if suppressed and finding_id == "LAC-EV-007":
        sec = [_event(0, 4624, "Security"), _event(1, 1102, "Security")]
        sysmon = [
            _event(
                12,
                1,
                "Microsoft-Windows-Sysmon/Operational",
                Image="C:\\Windows\\System32\\cmd.exe",
            )
        ]
    elif suppressed and finding_id == "LAC-EV-008":
        system = [_event(1, 104, "System", Channel="Microsoft-Windows-PowerShell/Operational")]
        sec = [_event(2, 4688, "Security", NewProcessName="C:\\Windows\\System32\\powershell.exe")]
        powershell = [_event(3, 400, "Microsoft-Windows-PowerShell/Operational")]
    elif not negative:
        if finding_id == "LAC-EV-001":
            sec = [_event(0, 4624, "Security"), _event(1, 1102, "Security")]
            sysmon = [
                _event(
                    12,
                    1,
                    "Microsoft-Windows-Sysmon/Operational",
                    Image="C:\\Windows\\System32\\cmd.exe",
                )
            ]
        elif finding_id == "LAC-EV-002":
            sec = [
                _event(
                    1,
                    4719,
                    "Security",
                    SubcategoryGuid=PROCESS_GUID,
                    AuditPolicyChanges="Success removed",
                )
            ]
        elif finding_id == "LAC-EV-003":
            if service_event_code == 1100:
                sec = [_event(1, service_event_code, "Security")]
            else:
                fields = (
                    {"param1": service_name, "param2": service_state}
                    if service_event_code in (7036, 7040)
                    else {}
                )
                system = [_event(1, service_event_code, "System", **fields)]
        elif finding_id == "LAC-EV-004":
            sec = [_event(h, 4624, "Security") for h in range(9)]
            sec.extend((_event(22, 4624, "Security"), _event(23, 4624, "Security")))
            system = [_event(12, 7036, "System")]
        elif finding_id == "LAC-EV-005":
            sec = [_event(20, 4624, "Security")]
            system = [_event(1, 7036, "System")]
        elif finding_id == "LAC-EV-006":
            sec = [make_event(NOW + timedelta(hours=2), 4624, "Security")]
        elif finding_id == "LAC-EV-007":
            sec = [_event(1, 4624, "Security")]
            sysmon = [
                _event(
                    2,
                    1,
                    "Microsoft-Windows-Sysmon/Operational",
                    Image="C:\\Windows\\System32\\cmd.exe",
                    ProcessId="100",
                )
            ]
        elif finding_id == "LAC-EV-008":
            sec = [
                _event(
                    2,
                    4688,
                    "Security",
                    NewProcessName="C:\\Windows\\System32\\powershell.exe",
                )
            ]
            powershell = [_event(3, 400, "Microsoft-Windows-PowerShell/Operational")]
        elif finding_id == "LAC-EV-009":
            sysmon = [_event(2, 4, "Microsoft-Windows-Sysmon/Operational", State="Stopped")]
            services = [{"name": "Sysmon64", "state": "Stopped", "start_mode": "Automatic"}]
        elif finding_id == "LAC-EV-010":
            sec = [
                _event(
                    2,
                    4688,
                    "Security",
                    NewProcessName="C:\\Windows\\System32\\cmd.exe",
                    ProcessId="1",
                )
            ]
            sysmon = [
                _event(
                    h,
                    1,
                    "Microsoft-Windows-Sysmon/Operational",
                    Image=f"C:\\Windows\\System32\\app{h}.exe",
                    ProcessId=str(h + 10),
                )
                for h in (3, 4, 5, 6)
            ]
        elif finding_id == "LAC-EV-011":
            builder.add_missing(source_id="evtx-security", reason="access_denied")
        elif finding_id == "LAC-EV-012":
            channels[0] = ChannelSpec("Security", is_enabled=False, last_write_utc=END)
            sec = [_event(2, 4624, "Security")]
        elif finding_id == "LAC-EV-013":
            builder.add_raw_source(
                "evtx-security", "evtx_xml", "sources/evtx-security.xml", b"<Events><Event>"
            )
        elif finding_id == "LAC-EV-014" or finding_id == "LAC-EV-015":
            sec = [_event(2, 4624, "Security")]

    if (finding_id != "LAC-EV-011" or negative) and (finding_id != "LAC-EV-013" or negative):
        builder.add_evtx(
            "evtx-security",
            "Security",
            sec,
            metadata=(
                {"record_count": 1, "max_events_per_channel": 1, "collection_truncated": True}
                if finding_id == "LAC-EV-015" and not negative
                else None
            ),
        )
    if finding_id != "LAC-EV-011" or negative:
        builder.add_evtx("evtx-system", "System", system)
    builder.add_evtx("evtx-sysmon", "Microsoft-Windows-Sysmon/Operational", sysmon)
    builder.add_evtx("evtx-powershell", "Microsoft-Windows-PowerShell/Operational", powershell)
    builder.add_auditpol(audit)
    builder.add_channels(channels)
    builder.add_host(
        services=services,
        powershell=powershell_config,
        artifacts={
            "prefetch": {
                "present": True,
                "directory": "C:\\Windows\\Prefetch",
                "file_count": len(prefetch),
            }
        },
    )
    builder.add_file_listing("prefetch", "prefetch", prefetch)
    builder.add_reg_text("registry", "Windows Registry Editor Version 5.00\n")
    path = builder.write()
    if finding_id == "LAC-EV-014" and not negative:
        builder.tamper("evtx-security")
    return path


def malformed_source_scenario(root: Path) -> Path:
    """Build an otherwise complete bundle with one malformed primary source."""
    builder = BundleBuilder(root, created_utc=NOW, window=(START, END))
    builder.add_raw_source(
        "evtx-security",
        "evtx_xml",
        "sources/evtx-security.xml",
        b"<Events><Event>",
        channel="Security",
    )
    builder.add_evtx("evtx-system", "System", [])
    builder.add_evtx("evtx-sysmon", "Microsoft-Windows-Sysmon/Operational", [])
    builder.add_evtx("evtx-powershell", "Microsoft-Windows-PowerShell/Operational", [])
    builder.add_auditpol([])
    builder.add_channels([])
    builder.add_host()
    builder.add_file_listing("prefetch", "prefetch", [])
    builder.add_reg_text("registry", "Windows Registry Editor Version 5.00\n")
    return builder.write()
