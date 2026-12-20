import json
from datetime import UTC, datetime

from fixtures.builders import (
    AuditRow,
    BundleBuilder,
    ChannelSpec,
    EventSpec,
    FileSpec,
)

from lacuna.analyze.base import AnalysisOptions
from lacuna.analyze.engine import analyze_bundle
from lacuna.ingest import ingest_bundle
from lacuna.model.bundle import load_bundle
from lacuna.security.limits import Limits


def test_all_seven_sources_parse(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    when = datetime(2026, 11, 29, 10, 15, tzinfo=UTC)
    builder.add_evtx(
        "evtx-security",
        "Security",
        [EventSpec(when, 4688, "Security", record_id=2814, fields={"NewProcessName": "cmd.exe"})],
    )
    builder.add_auditpol(
        [
            AuditRow(
                "Process Creation",
                "{0CCE922B-69AE-11D9-BED3-505054503030}",
                "Success and Failure",
            )
        ]
    )
    builder.add_channels([ChannelSpec("Security")])
    builder.add_host()
    builder.add_file_listing(
        "prefetch", "prefetch", [FileSpec("CMD.EXE-12345678.pf", modified_utc=when)]
    )
    builder.add_reg_text(
        "registry",
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging]\n"
        '"EnableScriptBlockLogging"=dword:00000001\n',
    )
    builder.add_jsonl(
        "events",
        [EventSpec(when, 4104, "Microsoft-Windows-PowerShell/Operational", record_id=1)],
    )
    bundle_path = builder.write()

    bundle = load_bundle(bundle_path)
    ingested = ingest_bundle(bundle, limits=Limits())

    assert set(ingested.sources) == {
        "evtx-security",
        "auditpol",
        "channels",
        "host",
        "prefetch",
        "registry",
        "events",
    }
    assert ingested.facts.get("config.audit.process_creation") == "enabled"
    assert ingested.facts.get("config.channel.security.enabled") is True
    assert ingested.facts.get("config.sysmon.service_state") == "absent"
    assert ingested.facts.get("config.powershell.winps_script_block_logging") is True
    assert ingested.facts.get("artifact.prefetch.count") == 1
    assert len(ingested.events) == 2


def test_malformed_jsonl_continues_and_jsonl_bad_line_warns(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    content = (
        b'{"timestamp_utc":"2026-11-29T10:00:00Z","fields":{}}\n'
        b"{bad json\n"
        b'{"timestamp_utc":"2026-11-29T11:00:00Z","fields":{"A":"ok"}}\n'
    )
    builder.add_raw_source("events", "jsonl_events", "sources/events.jsonl", content)
    bundle = load_bundle(builder.write())

    ingested = ingest_bundle(bundle, limits=Limits())

    source = ingested.sources["events"]
    assert source.stats.events == 2
    assert any(warning.code == "malformed_record" for warning in source.warnings)


def test_auditpol_unknown_inclusion_remains_unknown(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    builder.add_auditpol(
        [AuditRow("Process Creation", "{0CCE922B-69AE-11D9-BED3-505054503030}", "Sin auditoría?")]
    )
    bundle = load_bundle(builder.write())

    ingested = ingest_bundle(bundle, limits=Limits())

    assert ingested.facts.get("config.audit.process_creation") == "unknown"
    assert ingested.facts.get("config.audit.process_creation_detail") == "Sin auditoría?"


def test_auditpol_known_no_auditing_is_disabled(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    builder.add_auditpol(
        [AuditRow("Process Creation", "{0CCE922B-69AE-11D9-BED3-505054503030}", "No Auditing")]
    )
    bundle = load_bundle(builder.write())

    ingested = ingest_bundle(bundle, limits=Limits())

    assert ingested.facts.get("config.audit.process_creation") == "disabled"


def _event_xml(timestamp: str, extra: str = "") -> bytes:
    return (
        '<?xml version="1.0"?>'
        "<Events>"
        "<Event><System>"
        '<Provider Name="Test"/>'
        "<EventID>4688</EventID>"
        f'<TimeCreated SystemTime="{timestamp}"/>'
        "<Channel>Security</Channel>"
        "<EventRecordID>1</EventRecordID>"
        "</System>"
        f"<EventData>{extra}</EventData>"
        "</Event>"
        "</Events>"
    ).encode()


def test_xml_missing_timestamp_skips_and_other_source_retained(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    bad_xml = (
        b'<?xml version="1.0"?><Events><Event><System>'
        b"<EventID>4688</EventID><Channel>Security</Channel>"
        b"</System></Event></Events>"
    )
    builder.add_raw_source("evtx-security", "evtx_xml", "sources/security.xml", bad_xml)
    builder.add_jsonl(
        "events",
        [EventSpec(datetime(2026, 11, 29, tzinfo=UTC), 4104, "PowerShell", record_id=2)],
    )
    bundle = load_bundle(builder.write())

    ingested = ingest_bundle(bundle, limits=Limits())

    assert ingested.sources["evtx-security"].stats.events == 0
    assert ingested.sources["events"].stats.events == 1
    assert any(warning.code == "malformed_record" for warning in ingested.warnings)


def test_integrity_error_source_is_skipped(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    builder.add_jsonl(
        "events",
        [EventSpec(datetime(2026, 11, 29, tzinfo=UTC), 4104, "PowerShell")],
    )
    bundle_path = builder.write()
    builder.tamper("events")
    bundle = load_bundle(bundle_path, allow_unverified=True)

    ingested = ingest_bundle(bundle, limits=Limits())

    assert ingested.sources["events"].stats.events == 0
    assert any(warning.code == "integrity_skip" for warning in ingested.warnings)


def test_empty_json_sources_are_distinct(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    builder.add_channels([])
    builder.add_file_listing("prefetch", "prefetch", [])
    bundle = load_bundle(builder.write())

    ingested = ingest_bundle(bundle, limits=Limits())

    assert ingested.sources["channels"].stats.events == 0
    assert ingested.facts.get("artifact.prefetch.count") == 0


def test_channel_json_malformed_records_and_duplicate_names_are_explicit(tmp_path):
    builder = BundleBuilder(tmp_path / "bundle")
    document = {
        "schema": "lacuna.channels/1",
        "channels": [
            None,
            {"log_name": ""},
            {
                "log_name": "Security",
                "is_enabled": "yes",
                "maximum_size_bytes": True,
                "record_count": False,
                "last_write_utc": "not-a-timestamp",
                "log_mode": 3,
            },
            {"log_name": "security", "is_enabled": True},
            {
                "log_name": "Microsoft-Windows-Sysmon/Operational",
                "is_enabled": True,
                "maximum_size_bytes": 4096,
                "record_count": 8,
            },
        ],
    }
    builder.add_raw_source(
        "channels",
        "channels_json",
        "sources/channels.json",
        json.dumps(document).encode("utf-8"),
    )
    bundle = load_bundle(builder.write())

    source = ingest_bundle(bundle, limits=Limits()).sources["channels"]

    assert source.facts["config.channel.security.enabled"] is None
    assert source.facts["config.channel.security.max_size_bytes"] is None
    assert source.facts["config.channel.security.record_count"] is None
    assert source.facts["config.channel.sysmon_operational.enabled"] is True
    assert source.facts["config.channel.microsoft_windows_sysmon_operational.record_count"] == 8
    assert {warning.code for warning in source.warnings} >= {
        "malformed_record",
        "duplicate_channel",
    }


def test_file_listing_keeps_empty_distinct_from_malformed_entries(tmp_path):
    builder = BundleBuilder(tmp_path / "bundle")
    document = {
        "schema": "lacuna.file_listing/1",
        "artifact": "prefetch",
        "files": [
            None,
            {},
            {"name": "SYNTHETIC.EXE-12345678.pf", "modified_utc": 7, "size": 12},
        ],
    }
    builder.add_raw_source(
        "prefetch",
        "file_listing_json",
        "sources/prefetch.json",
        json.dumps(document).encode("utf-8"),
    )
    bundle = load_bundle(builder.write())

    source = ingest_bundle(bundle, limits=Limits()).sources["prefetch"]

    assert source.stats.artifacts == 1
    assert source.facts["artifact.prefetch.count"] == 1
    assert sum(warning.code == "malformed_record" for warning in source.warnings) == 3


def test_host_snapshot_invalid_values_remain_unknown(tmp_path):
    builder = BundleBuilder(tmp_path / "bundle")
    document = {
        "schema": "lacuna.host/1",
        "elevated": "true",
        "host": {"name": 4},
        "services": [],
        "defender": [],
        "powershell": {"winps": {"script_block_logging": "enabled"}},
        "artifacts": {
            "prefetch": {"present": "yes", "file_count": True},
            "amcache": {"present": None},
        },
    }
    builder.add_raw_source(
        "host",
        "host_json",
        "sources/host.json",
        json.dumps(document).encode("utf-8"),
    )
    bundle = load_bundle(builder.write())

    source = ingest_bundle(bundle, limits=Limits()).sources["host"]

    assert source.facts["config.host.elevated"] is None
    assert source.facts["config.host.name"] is None
    assert source.facts["config.sysmon.service_state"] == "absent"
    assert source.facts["config.defender.realtime_enabled"] is None
    assert source.facts["config.powershell.winps_script_block_logging"] is None
    assert source.facts["config.artifacts.prefetch_present"] is None
    assert source.facts["config.artifacts.prefetch_count"] is None
    assert source.facts["config.artifacts.amcache_present"] is None


def test_xml_entity_is_rejected(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    entity = (
        b'<!DOCTYPE Events [<!ENTITY xxe SYSTEM "file:///nonexistent">]>'
        b'<Events><Event><System><TimeCreated SystemTime="2026-11-29T10:00:00Z"/>'
        b"<Channel>Security</Channel></System></Event></Events>"
    )
    builder.add_raw_source("evtx-security", "evtx_xml", "sources/security.xml", entity)
    bundle = load_bundle(builder.write())

    ingested = ingest_bundle(bundle, limits=Limits())

    assert ingested.sources["evtx-security"].stats.events == 0
    assert any(warning.severity == "error" for warning in ingested.warnings)


def test_host_json_priority_wins_over_registry(tmp_path):
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
    builder.add_host(
        powershell={
            "winps": {"script_block_logging": True},
            "core": {"script_block_logging": False},
        }
    )
    builder.add_reg_text(
        "registry",
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging]\n"
        '"EnableScriptBlockLogging"=dword:00000000\n',
    )
    bundle = load_bundle(builder.write())

    ingested = ingest_bundle(bundle, limits=Limits())

    assert ingested.facts.get("config.powershell.winps_script_block_logging") is True
    assert len(ingested.facts.conflicts) == 1


def test_unknown_audit_policy_does_not_emit_disabled_finding(tmp_path):
    root = tmp_path / "bundle"
    when = datetime(2026, 11, 29, 10, 15, tzinfo=UTC)
    builder = BundleBuilder(root)
    builder.add_auditpol(
        [AuditRow("Process Creation", "{0CCE922B-69AE-11D9-BED3-505054503030}", "Sin auditoría?")]
    )
    builder.add_host(services=[{"name": "Sysmon64", "state": "Stopped"}])
    builder.add_file_listing(
        "prefetch", "prefetch", [FileSpec("CMD.EXE-12345678.pf", modified_utc=when)]
    )
    bundle = load_bundle(builder.write())
    ingested = ingest_bundle(bundle, limits=Limits())

    report = analyze_bundle(
        bundle,
        ingested,
        options=AnalysisOptions(now_utc=datetime(2026, 11, 30, 12, tzinfo=UTC)),
    )

    assert "LAC-EV-002" not in {finding.finding_id for finding in report.findings}
