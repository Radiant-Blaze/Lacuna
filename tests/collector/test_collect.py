"""Tests for the A4 collector wrapper and static read-only guard."""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

from lacuna.collect import run_collect

SCRIPT = Path(__file__).resolve().parents[2] / "collector" / "LacunaCollect.ps1"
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
