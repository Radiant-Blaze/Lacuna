"""Windows read-only bundle collector wrapper."""

from __future__ import annotations

import importlib.resources
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path


def _script_path() -> Path | None:
    root = Path(__file__).resolve().parents[2]
    development = root / "collector" / "LacunaCollect.ps1"
    if development.is_file():
        return development
    try:
        package_files = importlib.resources.files("lacuna")
        packaged = package_files.joinpath("collector", "LacunaCollect.ps1")
        candidate = Path(str(packaged))
        if candidate.is_file():
            return candidate
    except (AttributeError, ModuleNotFoundError, OSError):
        pass
    return None


def _format_utc(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def run_collect(
    *,
    out_dir: Path,
    start: datetime,
    end: datetime,
    channels: tuple[str, ...],
    max_events_per_channel: int,
    dry_run: bool,
) -> int:
    """Run the read-only PowerShell collector and return its exit code."""
    if sys.platform != "win32":
        print("collect is supported on Windows only", file=sys.stderr)
        return 2
    if any(ord(char) < 32 for char in str(out_dir)):
        print("error: output path must not contain control characters", file=sys.stderr)
        return 2
    if (out_dir / "manifest.json").is_file():
        print("error: refusing to overwrite an existing manifest.json", file=sys.stderr)
        return 2
    if start.tzinfo is None or end.tzinfo is None:
        print("error: start and end timestamps must include a timezone", file=sys.stderr)
        return 2
    if start >= end:
        print("error: start must be before end", file=sys.stderr)
        return 2
    if max_events_per_channel <= 0:
        print("error: max-events-per-channel must be a positive integer", file=sys.stderr)
        return 2
    if not channels:
        print("error: at least one channel is required", file=sys.stderr)
        return 2
    for channel in channels:
        if not channel or len(channel) > 512:
            print("error: invalid channel name", file=sys.stderr)
            return 2
        if any(ord(char) < 32 for char in channel):
            print("error: channel names must not contain control characters", file=sys.stderr)
            return 2

    script = _script_path()
    if script is None:
        print("error: collector script not found", file=sys.stderr)
        return 4
    powershell = shutil_which("powershell.exe")
    if powershell is None:
        powershell = shutil_which("powershell")
    if powershell is None:
        print("error: PowerShell executable not found", file=sys.stderr)
        return 4

    command = [
        powershell,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script),
        "-OutputDir",
        str(out_dir),
        "-StartTime",
        _format_utc(start),
        "-EndTime",
        _format_utc(end),
        "-Channels",
        ",".join(channels),
        "-MaxEventsPerChannel",
        str(max_events_per_channel),
    ]
    if dry_run:
        command.append("-DryRun")
    try:
        completed = subprocess.run(command, check=False)
    except OSError as exc:
        print(f"error: collector failed: {exc}", file=sys.stderr)
        return 4
    return completed.returncode


def shutil_which(name: str) -> str | None:
    """Small standard-library launcher lookup wrapper."""
    import shutil

    return shutil.which(name)
