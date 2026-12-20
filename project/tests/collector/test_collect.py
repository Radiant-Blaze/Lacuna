"""Tests for the A4 collector wrapper and static read-only guard."""

from __future__ import annotations

import json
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
    assert "Refusing to use a non-empty output directory." in text


def test_registry_policy_reads_are_gated_by_source_selection() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert '$sourceSet.Contains("registry-policy")' in text
    assert "EnableScriptBlockLogging" in text
    assert "EnableModuleLogging" in text
    assert "EnableTranscripting" in text


def test_collector_limit_contract_is_explicit() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "$probeLimit = [int64]$Limit + 1" in text
    assert "collection_truncated = $eventExport.collection_truncated" in text
    assert "max_events_per_channel = $MaxEventsPerChannel" in text
    assert "NoMatchingEventsFound,*" in text
    assert "Get-WinEvent -LogName $ChannelName -MaxEvents 1" not in text
    assert "No events were found|" not in text


def test_collector_permission_failures_have_explicit_reason_codes() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "Get-LacunaFailureReason" in text
    assert "Access to the event channel was denied." in text
    assert "Access to audit policy was denied." in text


def test_task_scheduler_is_a_bounded_default_event_source() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    channel = "Microsoft-Windows-TaskScheduler/Operational"
    assert f'"{channel}"' in text
    assert f'"{channel}" = "evtx-task-scheduler"' in text
    assert "Get-LacunaChannelEvents" in text
    assert "collection_truncated = $eventExport.collection_truncated" in text


def test_prefetch_collection_errors_are_not_all_reported_as_access_denied() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert (
        '$reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "unavailable"'
    ) in text
    assert 'Write-Missing "prefetch" "file_listing_json" $null $reason' in text


@pytest.mark.windows
def test_collector_event_window_helpers_execute_in_powershell_51() -> None:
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
    assert "PowerShell event-limit and time-window contract tests passed." in result.stdout


@pytest.mark.windows
def test_task_scheduler_only_collection_invokes_no_unselected_collectors(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Mocked collector execution requires Windows PowerShell.")
    powershell = shutil.which("powershell.exe") or shutil.which("powershell")
    if powershell is None:
        pytest.skip("Windows PowerShell is not installed.")
    output_dir = tmp_path / "synthetic-bundle"
    call_trace = tmp_path / "calls.txt"
    harness = Path(__file__).resolve().parent / "scope-isolation.ps1"
    result = subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(harness),
            "-CollectorPath",
            str(SCRIPT),
            "-OutputDir",
            str(output_dir),
            "-CallTrace",
            str(call_trace),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Mocked Task Scheduler-only scope and manifest checks passed." in result.stdout
    assert call_trace.read_text(encoding="utf-8").splitlines() == [
        "scope-mock-active",
        "Get-WinEvent -ListLog:Microsoft-Windows-TaskScheduler/Operational",
        "Get-WinEvent -FilterHashtable:Microsoft-Windows-TaskScheduler/Operational",
    ]
    manifest = json.loads((output_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["host"] == {}
    assert [source["id"] for source in manifest["sources"]] == ["evtx-task-scheduler"]
    assert manifest["collection"]["complete"] is False
    assert manifest["collection"]["selection"]["selected_source_families"] == ["event-logs"]
    assert all(
        outcome["state"] == "not_selected"
        for outcome in manifest["collection"]["outcomes"]
        if outcome["source_family"] != "event-logs"
    )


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
