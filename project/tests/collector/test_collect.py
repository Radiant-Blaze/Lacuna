"""Tests for the A4 collector wrapper and static read-only guard."""

from __future__ import annotations

import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from lacuna.collect import run_collect

SCRIPT = Path(__file__).resolve().parents[3] / "collector" / "LacunaCollect.ps1"
FORBIDDEN = (
    "Clear-EventLog",
    "Remove-EventLog",
    "wevtutil cl",
    "Set-Service",
    "Stop-Service",
    "Restart-Service",
    "Set-ItemProperty",
    "New-ItemProperty",
    "Remove-ItemProperty",
    "reg add",
    "reg delete",
    "Invoke-Expression",
)


def test_collector_static_guard() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    for forbidden in FORBIDDEN:
        location = text.lower().find(forbidden.lower())
        assert forbidden.lower() not in text.lower(), (forbidden, location)
    assert "output directory that is a reparse point" in text
    assert "sources directory that is a reparse point" in text


def test_powershell_policy_snapshot_uses_collected_values() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert (
        '$coreTranscript = Get-DwordSetting "HKLM:\\SOFTWARE\\Policies\\Microsoft\\'
        'PowerShellCore\\Transcription" "EnableTranscripting"'
    ) in text
    assert "script_block_logging = $winpsScript" in text
    assert "module_logging = $winpsModule" in text
    assert "transcription = $winpsTranscript" in text
    assert "script_block_logging = $coreScript" in text
    assert "module_logging = $coreModule" in text
    assert "transcription = $coreTranscript" in text


def test_collector_limit_contract_is_explicit() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "$probeLimit = [int64]$Limit + 1" in text
    assert "collection_truncated = $eventExport.collection_truncated" in text
    assert "max_events_per_channel = $MaxEventsPerChannel" in text
    assert "NoMatchingEventsFound,*" in text
    assert "No events were found|" not in text


def test_collector_permission_failures_have_explicit_reason_codes() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "Get-LacunaFailureReason" in text
    assert "Access to the event channel was denied." in text
    assert "Access to audit policy was denied." in text


@pytest.mark.windows
def test_collector_event_limit_helper_executes_in_powershell_51() -> None:
    if sys.platform != "win32":
        pytest.skip("Windows PowerShell 5.1 is only available on Windows.")
    powershell = shutil.which("powershell.exe") or shutil.which("powershell")
    if powershell is None:
        pytest.skip("Windows PowerShell is not installed.")
    harness = Path(__file__).resolve().parent / "event-limit.ps1"
    result = subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(harness),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PowerShell event-limit contract tests passed." in result.stdout


def test_wrapper_rejects_invalid_window() -> None:
    now = datetime(2026, 11, 30, tzinfo=UTC)
    assert run_collect(
        out_dir=Path("unused"),
        start=now,
        end=now,
        channels=("Application",),
        max_events_per_channel=20,
        dry_run=True,
    ) == (2 if sys.platform != "win32" else 2)
