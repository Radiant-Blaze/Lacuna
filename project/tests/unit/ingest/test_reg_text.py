from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from lacuna.ingest.base import ParseContext, ParseResult
from lacuna.ingest.reg_text import RegTextParser
from lacuna.model.bundle import SourceRef
from lacuna.security.limits import Limits
from lacuna.util.hashing import sha256_bytes


def _parse_registry(
    tmp_path: Path,
    content: bytes,
    *,
    limits: Limits | None = None,
) -> ParseResult:
    path = tmp_path / "source.reg"
    path.write_bytes(content)
    source = SourceRef(
        "registry",
        "reg_text",
        "source.reg",
        sha256_bytes(content),
        len(content),
        "test",
        datetime(2026, 1, 1, tzinfo=UTC),
        None,
        {},
    )
    return RegTextParser().parse(source, path, ParseContext(source, limits or Limits()))


def test_registry_policies_and_event_channel_settings_are_normalized(
    tmp_path: Path,
) -> None:
    content = (
        b"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell"
        b"\\ScriptBlockLogging]\n"
        b'"EnableScriptBlockLogging"=dword:0000000\\\n'
        b"1\n"
        b"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell"
        b"\\ModuleLogging]\n"
        b'"EnableModuleLogging"=qword:0000000000000001\n'
        b"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT"
        b"\\Channels\\Microsoft-Windows-Test/Operational]\n"
        b'"Enabled"=dword:00000001\n'
        b'"MaxSize"=dword:00001000\n'
        b"[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\System]\n"
        b'"Enabled"=dword:00000000\n'
        b"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Unrelated]\n"
        b'"Ignored"=dword:00000001\n'
    )

    result = _parse_registry(tmp_path, content)

    assert result.facts["config.powershell.winps_script_block_logging"] is True
    assert result.facts["config.powershell.winps_module_logging"] == 1
    assert result.facts["config.channel.microsoft_windows_test_operational.enabled"] is True
    assert result.facts["config.channel.microsoft_windows_test_operational.max_size_bytes"] == 4096
    assert result.facts["config.channel.system.enabled"] is False
    assert result.warnings == []


def test_registry_utf16_export_is_decoded_with_its_bom(tmp_path: Path) -> None:
    content = (
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell"
        "\\ScriptBlockLogging]\r\n"
        '"EnableScriptBlockLogging"=dword:00000001\r\n'
    ).encode("utf-16")

    result = _parse_registry(tmp_path, content)

    assert result.facts["config.powershell.winps_script_block_logging"] is True
    assert result.warnings == []


def test_registry_invalid_values_and_oversized_lines_warn_without_facts(
    tmp_path: Path,
) -> None:
    long_assignment = b'"' + b"x" * 120 + b'"=dword:00000001\n'
    content = b"".join(
        [
            b"[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\System]\n",
            b'"Enabled"=hex:01,02\n',
            long_assignment,
        ]
    )

    result = _parse_registry(
        tmp_path,
        content,
        limits=replace(Limits(), line_chars=100),
    )

    assert result.facts == {}
    assert {warning.code for warning in result.warnings} == {"line_limit", "unknown_value"}


def test_registry_invalid_encoding_is_reported_as_malformed_source(
    tmp_path: Path,
) -> None:
    result = _parse_registry(tmp_path, b"\xff")

    assert result.facts == {}
    assert len(result.warnings) == 1
    assert result.warnings[0].code == "malformed_reg"
    assert result.warnings[0].severity == "error"
