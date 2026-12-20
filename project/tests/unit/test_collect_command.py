from argparse import Namespace
from pathlib import Path

import pytest

from Lacuna.cli_commands import collect as collect_command
from lacuna.collect import _validate_output_directory


def test_collect_default_selection_preserves_legacy_channels_and_families(
    monkeypatch, tmp_path: Path
) -> None:
    captured: dict[str, object] = {}

    def fake_run_collect(**kwargs: object) -> int:
        captured.update(kwargs)
        return 0

    monkeypatch.setattr(collect_command, "run_collect", fake_run_collect)
    args = Namespace(
        start="2026-11-29T00:00:00Z",
        end="2026-11-30T00:00:00Z",
        channels=None,
        sources=None,
        out=tmp_path / "unused",
        max_events_per_channel=100,
        dry_run=True,
    )

    assert collect_command._collect(args) == 0
    assert captured["channels"] == (
        "Security",
        "System",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-PowerShell/Operational",
        "PowerShellCore/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
    )
    assert captured["sources"] is None


def test_collect_explicit_task_scheduler_selection_is_narrow(monkeypatch, tmp_path: Path) -> None:
    captured: dict[str, object] = {}
    monkeypatch.setattr(
        collect_command,
        "run_collect",
        lambda **kwargs: captured.update(kwargs) or 0,
    )
    args = Namespace(
        start="2026-11-29T00:00:00Z",
        end="2026-11-30T00:00:00Z",
        channels=" Microsoft-Windows-TaskScheduler/Operational ",
        sources="EVENT-LOGS",
        out=tmp_path / "unused",
        max_events_per_channel=20,
        dry_run=True,
    )

    assert collect_command._collect(args) == 0
    assert captured["channels"] == ("Microsoft-Windows-TaskScheduler/Operational",)
    assert captured["sources"] == ("event-logs",)


@pytest.mark.parametrize("channels", ["", " ", ",", "Application,,System"])
def test_collect_rejects_explicitly_empty_or_ambiguous_channels(
    channels: str, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    args = Namespace(
        start="2026-11-29T00:00:00Z",
        end="2026-11-30T00:00:00Z",
        channels=channels,
        sources="event-logs",
        out=tmp_path / "unused",
        max_events_per_channel=20,
        dry_run=True,
    )

    assert collect_command._collect(args) == 2
    assert "channel selection" in capsys.readouterr().err


@pytest.mark.parametrize("sources", ["", " ", ",", "event-logs,"])
def test_collect_rejects_explicitly_empty_or_ambiguous_source_families(
    sources: str, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    args = Namespace(
        start="2026-11-29T00:00:00Z",
        end="2026-11-30T00:00:00Z",
        channels="Microsoft-Windows-TaskScheduler/Operational",
        sources=sources,
        out=tmp_path / "unused",
        max_events_per_channel=20,
        dry_run=True,
    )

    assert collect_command._collect(args) == 2
    assert "source family selection" in capsys.readouterr().err


def test_collect_rejects_unknown_source_family(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    args = Namespace(
        start="2026-11-29T00:00:00Z",
        end="2026-11-30T00:00:00Z",
        channels="Application",
        sources="host-everything",
        out=tmp_path / "unused",
        max_events_per_channel=20,
        dry_run=True,
    )

    assert collect_command._collect(args) == 2
    assert "unsupported source family" in capsys.readouterr().err


def test_output_directory_accepts_empty_directory_and_rejects_mixed_or_invalid_paths(
    tmp_path: Path,
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _validate_output_directory(empty) is None

    interrupted = tmp_path / "interrupted"
    (interrupted / "sources").mkdir(parents=True)
    (interrupted / "sources" / "partial.xml").write_text("<Events>", encoding="utf-8")
    assert "non-empty" in (_validate_output_directory(interrupted) or "")

    file_path = tmp_path / "not-a-directory"
    file_path.write_text("not a directory", encoding="utf-8")
    assert "not a directory" in (_validate_output_directory(file_path) or "")
