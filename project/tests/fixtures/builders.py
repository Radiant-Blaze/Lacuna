import csv
import io
import json
import xml.sax.saxutils
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from lacuna.model.bundle import SUPPORTED_SOURCE_KINDS
from lacuna.util.hashing import sha256_bytes
from lacuna.util.time import ensure_utc, format_utc

_DEFAULT_CREATED = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
_DEFAULT_START = datetime(2026, 11, 23, 0, 0, tzinfo=UTC)
_DEFAULT_END = datetime(2026, 11, 30, 0, 0, tzinfo=UTC)
_EXTENSIONS = {
    "evtx_xml": "xml",
    "auditpol_csv": "csv",
    "channels_json": "json",
    "host_json": "json",
    "file_listing_json": "json",
    "reg_text": "reg",
    "jsonl_events": "jsonl",
}


@dataclass(frozen=True)
class EventSpec:
    timestamp: datetime
    event_code: int | None
    channel: str
    provider: str = "Microsoft-Windows-Test"
    record_id: int | None = None
    user: str | None = None
    fields: Mapping[str, str] = field(default_factory=dict)
    computer: str = "WS-01"


@dataclass(frozen=True)
class AuditRow:
    subcategory: str
    guid: str
    inclusion: str
    exclusion: str = ""
    target: str = "SYSTEM"


@dataclass(frozen=True)
class ChannelSpec:
    log_name: str
    is_enabled: bool = True
    max_size_bytes: int = 67_108_864
    record_count: int = 1000
    last_write_utc: datetime | None = None
    log_mode: str = "Circular"


@dataclass(frozen=True)
class FileSpec:
    name: str
    size: int = 1234
    modified_utc: datetime | None = None
    created_utc: datetime | None = None
    accessed_utc: datetime | None = None


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode(
        "utf-8"
    )


def _timestamp(value: datetime) -> str:
    normalized = ensure_utc(value)
    result = normalized.isoformat(timespec="microseconds" if normalized.microsecond else "seconds")
    return result.replace("+00:00", "Z")


class BundleBuilder:
    def __init__(
        self,
        root: Path,
        *,
        bundle_id: str = "test-bundle",
        created_utc: datetime = _DEFAULT_CREATED,
        window: tuple[datetime, datetime] | None = (_DEFAULT_START, _DEFAULT_END),
        host: Mapping[str, Any] | None = None,
    ) -> None:
        self.root = Path(root)
        self.bundle_id = bundle_id
        self.created_utc = ensure_utc(created_utc)
        self.window = (
            (ensure_utc(window[0]), ensure_utc(window[1])) if window is not None else None
        )
        self.host = dict(
            host
            or {
                "name": "WS-01",
                "os_name": "Windows 11 Pro",
                "os_version": "10.0.22631",
                "build": "22631.4460",
                "architecture": "AMD64",
                "timezone": "UTC",
            }
        )
        self._sources: list[dict[str, Any]] = []
        self._missing: list[dict[str, Any]] = []
        self._written = False
        self._source_paths: dict[str, Path] = {}
        self._manifest: dict[str, Any] | None = None

    def _add_source(
        self,
        source_id: str,
        kind: str,
        content: bytes,
        *,
        relative_path: str | None = None,
        channel: str | None = None,
        collected_utc: datetime | None = None,
        metadata: Mapping[str, Any] | None = None,
        origin: str | None = None,
    ) -> None:
        if self._written:
            raise RuntimeError("sources cannot be added after write()")
        if kind not in SUPPORTED_SOURCE_KINDS:
            raise ValueError(f"unsupported source kind: {kind}")
        if any(source["id"] == source_id for source in self._sources):
            raise ValueError(f"duplicate source id: {source_id}")
        relative_path = relative_path or f"sources/{source_id}.{_EXTENSIONS[kind]}"
        self._sources.append(
            {
                "id": source_id,
                "kind": kind,
                "path": relative_path,
                "content": content,
                "channel": channel,
                "collected_utc": ensure_utc(collected_utc or self.created_utc),
                "metadata": dict(metadata or {}),
                "origin": origin or f"synthetic {kind} fixture",
            }
        )

    def add_evtx(
        self,
        source_id: str,
        channel: str,
        events: Iterable[EventSpec],
        *,
        collected_utc: datetime | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        chunks = ['<?xml version="1.0" encoding="utf-8"?>\n<Events>\n']
        for event in events:
            system = [
                f"<Provider Name={xml.sax.saxutils.quoteattr(event.provider)} />",
                (
                    "<TimeCreated SystemTime="
                    f"{xml.sax.saxutils.quoteattr(_timestamp(event.timestamp))} />"
                ),
                f"<Channel>{xml.sax.saxutils.escape(event.channel)}</Channel>",
                f"<Computer>{xml.sax.saxutils.escape(event.computer)}</Computer>",
            ]
            if event.event_code is not None:
                system.insert(1, f"<EventID>{event.event_code}</EventID>")
            if event.record_id is not None:
                system.append(f"<EventRecordID>{event.record_id}</EventRecordID>")
            event_data: list[str] = []
            if event.user is not None:
                event_data.append(
                    "<Data Name=\"TargetUserName\">"
                    f"{xml.sax.saxutils.escape(event.user)}</Data>"
                )
            for name, value in sorted(event.fields.items()):
                event_data.append(
                    f"<Data Name={xml.sax.saxutils.quoteattr(name)}>"
                    f"{xml.sax.saxutils.escape(str(value))}</Data>"
                )
            chunks.append("<Event><System>" + "".join(system) + "</System>")
            if event_data:
                chunks.append("<EventData>" + "".join(event_data) + "</EventData>")
            chunks.append("</Event>\n")
        chunks.append("</Events>\n")
        self._add_source(
            source_id,
            "evtx_xml",
            "".join(chunks).encode("utf-8"),
            channel=channel,
            collected_utc=collected_utc,
            metadata=metadata,
        )

    def add_auditpol(
        self,
        rows: Iterable[AuditRow],
        *,
        source_id: str = "auditpol",
        collected_utc: datetime | None = None,
    ) -> None:
        output = io.StringIO(newline="")
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(
            [
                "Machine Name",
                "Policy Target",
                "Subcategory",
                "Subcategory GUID",
                "Inclusion Setting",
                "Exclusion Setting",
            ]
        )
        for row in rows:
            writer.writerow(
                ["", row.target, row.subcategory, row.guid, row.inclusion, row.exclusion]
            )
        self._add_source(
            source_id,
            "auditpol_csv",
            output.getvalue().encode("utf-8"),
            collected_utc=collected_utc,
        )

    def add_channels(
        self,
        channels: Iterable[ChannelSpec],
        *,
        source_id: str = "channels",
        collected_utc: datetime | None = None,
    ) -> None:
        collected = ensure_utc(collected_utc or self.created_utc)
        document = {
            "schema": "lacuna.channels/1",
            "collected_utc": _timestamp(collected),
            "channels": [
                {
                    "log_name": channel.log_name,
                    "is_enabled": channel.is_enabled,
                    "log_mode": channel.log_mode,
                    "maximum_size_bytes": channel.max_size_bytes,
                    "record_count": channel.record_count,
                    "last_write_utc": (
                        _timestamp(channel.last_write_utc)
                        if channel.last_write_utc is not None
                        else None
                    ),
                    "file_path": None,
                }
                for channel in channels
            ],
        }
        self._add_source(
            source_id,
            "channels_json",
            _json_bytes(document),
            collected_utc=collected,
        )

    def add_host(
        self,
        *,
        source_id: str = "host",
        elevated: bool = True,
        host: Mapping[str, Any] | None = None,
        services: Iterable[Mapping[str, str]] = (),
        defender: Mapping[str, Any] | None = None,
        powershell: Mapping[str, Any] | None = None,
        artifacts: Mapping[str, Any] | None = None,
        collected_utc: datetime | None = None,
    ) -> None:
        collected = ensure_utc(collected_utc or self.created_utc)
        document = {
            "schema": "lacuna.host/1",
            "collected_utc": _timestamp(collected),
            "elevated": elevated,
            "host": dict(host or self.host),
            "services": [dict(item) for item in services],
            "defender": dict(defender or {"available": True, "real_time_protection_enabled": True}),
            "powershell": dict(
                powershell
                or {
                    "winps": {
                        "script_block_logging": True,
                        "module_logging": False,
                        "transcription": False,
                    },
                    "core": {
                        "script_block_logging": False,
                        "module_logging": False,
                        "transcription": False,
                    },
                }
            ),
            "artifacts": dict(
                artifacts
                or {
                    "prefetch": {
                        "present": True,
                        "directory": "C:\\Windows\\Prefetch",
                        "file_count": 0,
                    }
                }
            ),
        }
        self._add_source(
            source_id,
            "host_json",
            _json_bytes(document),
            collected_utc=collected,
        )

    def add_file_listing(
        self,
        source_id: str,
        artifact: str,
        files: Iterable[FileSpec],
        *,
        root: str = "C:\\Windows\\Prefetch",
        collected_utc: datetime | None = None,
    ) -> None:
        collected = ensure_utc(collected_utc or self.created_utc)
        document = {
            "schema": "lacuna.file_listing/1",
            "artifact": artifact,
            "root": root,
            "collected_utc": _timestamp(collected),
            "files": [
                {
                    "name": item.name,
                    "path": f"{root}\\{item.name}",
                    "size": item.size,
                    "created_utc": _timestamp(item.created_utc) if item.created_utc else None,
                    "modified_utc": _timestamp(item.modified_utc) if item.modified_utc else None,
                    "accessed_utc": _timestamp(item.accessed_utc) if item.accessed_utc else None,
                }
                for item in files
            ],
        }
        self._add_source(
            source_id,
            "file_listing_json",
            _json_bytes(document),
            collected_utc=collected,
        )

    def add_reg_text(
        self,
        source_id: str,
        text: str,
        *,
        collected_utc: datetime | None = None,
    ) -> None:
        self._add_source(
            source_id,
            "reg_text",
            text.encode("utf-8"),
            collected_utc=collected_utc,
        )

    def add_jsonl(
        self,
        source_id: str,
        events: Iterable[EventSpec],
        *,
        collected_utc: datetime | None = None,
    ) -> None:
        records: list[str] = []
        for event in events:
            record: dict[str, Any] = {
                "timestamp_utc": _timestamp(event.timestamp),
                "channel": event.channel,
                "provider": event.provider,
                "event_code": event.event_code,
                "record_id": event.record_id,
                "computer": event.computer,
                "user": event.user,
                "fields": dict(sorted(event.fields.items())),
            }
            records.append(json.dumps(record, ensure_ascii=False, sort_keys=True))
        content = ("\n".join(records) + ("\n" if records else "")).encode("utf-8")
        self._add_source(
            source_id,
            "jsonl_events",
            content,
            collected_utc=collected_utc,
        )

    def add_raw_source(
        self,
        source_id: str,
        kind: str,
        relative_path: str,
        content: bytes,
        *,
        channel: str | None = None,
        collected_utc: datetime | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._add_source(
            source_id,
            kind,
            content,
            relative_path=relative_path,
            channel=channel,
            collected_utc=collected_utc,
            metadata=metadata,
        )

    def add_missing(
        self,
        *,
        source_id: str | None = None,
        kind: str | None = None,
        channel: str | None = None,
        reason: str = "collection_error",
        detail: str = "",
    ) -> None:
        item: dict[str, Any] = {"reason": reason, "detail": detail}
        if source_id is not None:
            item["source_id"] = source_id
        if kind is not None:
            item["kind"] = kind
        if channel is not None:
            item["channel"] = channel
        self._missing.append(item)

    def _manifest_document(self) -> dict[str, Any]:
        sources = []
        for source in sorted(self._sources, key=lambda item: item["id"]):
            content: bytes = source["content"]
            entry: dict[str, Any] = {
                "id": source["id"],
                "kind": source["kind"],
                "path": source["path"],
                "sha256": sha256_bytes(content),
                "size": len(content),
                "origin": source["origin"],
                "collected_utc": format_utc(source["collected_utc"]),
                "channel": source["channel"],
                "metadata": source["metadata"],
            }
            sources.append(entry)
        document: dict[str, Any] = {
            "schema": "lacuna.bundle/1",
            "bundle_id": self.bundle_id,
            "created_utc": format_utc(self.created_utc),
            "tool": {"name": "lacuna-test-builder", "version": "0.1.0"},
            "host": self.host,
            "collection": {
                "elevated": True,
                "commands": [],
                "missing": self._missing,
                "notes": None,
            },
            "sources": sources,
        }
        if self.window is not None:
            document["window"] = {
                "start_utc": format_utc(self.window[0]),
                "end_utc": format_utc(self.window[1]),
            }
        return document

    def write(self, *, manifest_overrides: Mapping[str, Any] | None = None) -> Path:
        self.root.mkdir(parents=True, exist_ok=True)
        self._source_paths.clear()
        for source in self._sources:
            relative = Path(*source["path"].split("/"))
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source["content"])
            self._source_paths[source["id"]] = destination
        document = self._manifest_document()
        if manifest_overrides:
            document.update(manifest_overrides)
        self.root.joinpath("manifest.json").write_bytes(_json_bytes(document))
        self._manifest = document
        self._written = True
        return self.root

    def tamper(self, source_id: str, *, mode: str = "byte") -> None:
        if not self._written or self._manifest is None:
            raise RuntimeError("write() must be called before tamper()")
        if mode not in {"byte", "hash", "size", "path", "missing"}:
            raise ValueError(f"unsupported tamper mode: {mode}")
        source = next((item for item in self._manifest["sources"] if item["id"] == source_id), None)
        if source is None:
            raise KeyError(source_id)
        file_path = self._source_paths[source_id]
        if mode == "byte":
            content = bytearray(file_path.read_bytes())
            if content:
                content[0] ^= 1
            else:
                content.append(1)
            file_path.write_bytes(content)
        elif mode == "hash":
            source["sha256"] = "0" * 64 if source["sha256"] != "0" * 64 else "1" * 64
        elif mode == "size":
            source["size"] += 1
        elif mode == "path":
            source["path"] = "../outside"
        elif mode == "missing":
            file_path.unlink(missing_ok=True)
        self.root.joinpath("manifest.json").write_bytes(_json_bytes(self._manifest))


def make_event(
    when: datetime,
    code: int,
    channel: str,
    *,
    record_id: int | None = None,
    user: str = "analyst",
    fields: Mapping[str, str] | None = None,
) -> EventSpec:
    return EventSpec(
        timestamp=ensure_utc(when),
        event_code=code,
        channel=channel,
        record_id=record_id,
        user=user,
        fields=dict(fields or {}),
    )


def make_clean_bundle(root: Path) -> Path:
    start = datetime(2026, 11, 29, 0, 0, tzinfo=UTC)
    security_events: list[EventSpec] = []
    process_times: list[datetime] = []
    for index in range(10):
        when = start + timedelta(hours=index * 2 + 1)
        process_times.append(when)
        security_events.append(
            make_event(
                when,
                4688,
                "Security",
                record_id=100 + index,
                fields={"NewProcessName": "C:\\Windows\\System32\\powershell.exe"},
            )
        )
        if index % 2 == 0:
            security_events.append(
                make_event(when + timedelta(minutes=5), 4624, "Security", record_id=200 + index)
            )
        else:
            security_events.append(
                make_event(when + timedelta(minutes=5), 4634, "Security", record_id=200 + index)
            )
    security_events.append(
        make_event(
            start + timedelta(hours=12),
            4719,
            "Security",
            record_id=300,
            fields={"SubcategoryGuid": "{0CCE922B-69AE-11D9-BED3-505054503030}"},
        )
    )
    system_events = [
        make_event(start + timedelta(hours=index * 2), 7036, "System", record_id=400 + index)
        for index in range(12)
    ]
    system_events.extend(
        [
            make_event(start - timedelta(hours=2), 6005, "System", record_id=499),
            make_event(start - timedelta(hours=1), 6006, "System", record_id=500),
        ]
    )
    sysmon_events = [
        make_event(
            when,
            1,
            "Microsoft-Windows-Sysmon/Operational",
            record_id=600 + index,
            fields={
                "Image": "C:\\Windows\\System32\\powershell.exe",
                "ProcessId": str(800 + index),
            },
        )
        for index, when in enumerate(process_times)
    ]
    sysmon_events.extend(
        make_event(
            start + timedelta(hours=index * 3 + 2),
            code,
            "Microsoft-Windows-Sysmon/Operational",
        )
        for index, code in enumerate((11, 12, 13))
    )
    powershell_events = [
        make_event(
            when + timedelta(seconds=2),
            4104,
            "Microsoft-Windows-PowerShell/Operational",
            record_id=700 + index,
            fields={"ScriptBlockId": f"synthetic-{index}"},
        )
        for index, when in enumerate(process_times)
    ]
    builder = BundleBuilder(
        root,
        bundle_id="clean-synthetic",
        window=(start, start + timedelta(days=1)),
    )
    builder.add_evtx("evtx-security", "Security", security_events)
    builder.add_evtx("evtx-system", "System", system_events)
    builder.add_evtx("evtx-sysmon", "Microsoft-Windows-Sysmon/Operational", sysmon_events)
    builder.add_evtx(
        "evtx-powershell",
        "Microsoft-Windows-PowerShell/Operational",
        powershell_events,
    )
    builder.add_auditpol(
        [
            AuditRow(
                "Process Creation",
                "{0CCE922B-69AE-11D9-BED3-505054503030}",
                "Success and Failure",
            ),
            AuditRow("Logon", "{0CCE9215-69AE-11D9-BED3-505054503030}", "Success"),
        ]
    )
    builder.add_channels(
        [
            ChannelSpec(channel, last_write_utc=start + timedelta(hours=23, minutes=59))
            for channel in (
                "Security",
                "System",
                "Microsoft-Windows-Sysmon/Operational",
                "Microsoft-Windows-PowerShell/Operational",
            )
        ]
    )
    builder.add_host(
        services=[{"name": "Sysmon64", "state": "Running", "start_mode": "Automatic"}],
        artifacts={
            "prefetch": {
                "present": True,
                "directory": "C:\\Windows\\Prefetch",
                "file_count": 10,
            }
        },
    )
    builder.add_file_listing(
        "prefetch",
        "prefetch",
        [
            FileSpec(
                name=f"POWERSHELL.EXE-{index:08X}.pf",
                modified_utc=process_times[index],
            )
            for index in range(10)
        ],
    )
    builder.add_reg_text(
        "registry",
        'Windows Registry Editor Version 5.00\n\n'
        '[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging]\n'
        '"EnableScriptBlockLogging"=dword:00000001\n',
    )
    builder.add_jsonl(
        "interop-events",
        [
            make_event(when, 4688, "Security", record_id=900 + index)
            for index, when in enumerate(process_times)
        ],
    )
    return builder.write()


def _add_minimal_sources(builder: BundleBuilder, *, clear_security: bool) -> None:
    base = datetime(2026, 11, 30, 2, 0, tzinfo=UTC)
    security_events = [
        make_event(base - timedelta(minutes=1), 4688, "Security", record_id=1),
    ]
    if clear_security:
        security_events.append(
            make_event(base + timedelta(minutes=11), 1102, "Security", record_id=2)
        )
    builder.add_evtx("evtx-security", "Security", security_events)
    builder.add_evtx(
        "evtx-system",
        "System",
        [make_event(base, 7036, "System", record_id=3)],
    )
    builder.add_evtx(
        "evtx-sysmon",
        "Microsoft-Windows-Sysmon/Operational",
        [make_event(base, 1, "Microsoft-Windows-Sysmon/Operational", record_id=4)],
    )
    builder.add_evtx(
        "evtx-powershell",
        "Microsoft-Windows-PowerShell/Operational",
        [make_event(base, 4104, "Microsoft-Windows-PowerShell/Operational", record_id=5)],
    )
    builder.add_auditpol(
        [
            AuditRow(
                "Process Creation",
                "{0CCE922B-69AE-11D9-BED3-505054503030}",
                "Success and Failure",
            ),
            AuditRow("Logon", "{0CCE9215-69AE-11D9-BED3-505054503030}", "Success"),
        ]
    )
    builder.add_channels(
        [
            ChannelSpec("Security"),
            ChannelSpec("System"),
            ChannelSpec("Microsoft-Windows-Sysmon/Operational"),
            ChannelSpec("Microsoft-Windows-PowerShell/Operational"),
        ]
    )
    builder.add_host(
        services=[{"name": "Sysmon64", "state": "Running", "start_mode": "Automatic"}]
    )
    builder.add_file_listing(
        "prefetch",
        "prefetch",
        [FileSpec("RUNDLL32.EXE-1234ABCD.pf", modified_utc=base)],
    )
    builder.add_reg_text("registry", "Windows Registry Editor Version 5.00\n")
    builder.add_jsonl(
        "interop-events",
        [make_event(base, 4688, "Security", record_id=6)],
    )


def make_minimal_bundle(root: Path, *, clear_security: bool = False) -> Path:
    builder = BundleBuilder(
        root,
        bundle_id="clear-security-synthetic" if clear_security else "clean-minimal-synthetic",
    )
    _add_minimal_sources(builder, clear_security=clear_security)
    return builder.write()
