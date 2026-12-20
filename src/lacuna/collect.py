"""Windows read-only bundle collector wrapper."""

from __future__ import annotations

import importlib.resources
import stat
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_CHANNELS = (
    "Security",
    "System",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "PowerShellCore/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
)

SOURCE_FAMILIES = (
    "event-logs",
    "audit-policy",
    "channel-state",
    "host-metadata",
    "service-metadata",
    "defender-metadata",
    "registry-policy",
    "prefetch-metadata",
)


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
    utc_value = value.astimezone(UTC)
    timespec = "microseconds" if utc_value.microsecond else "seconds"
    return utc_value.isoformat(timespec=timespec).replace("+00:00", "Z")


def _validate_output_directory(out_dir: Path) -> str | None:
    try:
        info = out_dir.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"error: cannot inspect output path: {exc}"
    if stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & 0x400):
        return "error: refusing to use an output directory that is a reparse point"
    if not stat.S_ISDIR(info.st_mode):
        return "error: output path exists and is not a directory"
    try:
        if any(out_dir.iterdir()):
            return "error: refusing to use a non-empty output directory"
    except OSError as exc:
        return f"error: cannot inspect output directory: {exc}"
    return None


def run_collect(
    *,
    out_dir: Path,
    start: datetime,
    end: datetime,
    channels: tuple[str, ...],
    sources: tuple[str, ...] | None = None,
    max_events_per_channel: int,
    dry_run: bool,
) -> int:
    """Run the read-only PowerShell collector and return its exit code."""
    output_error = _validate_output_directory(out_dir)
    if output_error is not None:
        print(output_error, file=sys.stderr)
        return 2
    if sys.platform != "win32":
        print("collect is supported on Windows only", file=sys.stderr)
        return 2
    if any(ord(char) < 32 for char in str(out_dir)):
        print("error: output path must not contain control characters", file=sys.stderr)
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
    if sources is not None:
        if not sources:
            print("error: at least one source family is required", file=sys.stderr)
            return 2
        invalid_sources = sorted(set(sources) - set(SOURCE_FAMILIES))
        if invalid_sources:
            print(
                f"error: unsupported source family: {', '.join(invalid_sources)}",
                file=sys.stderr,
            )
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
    if sources is not None:
        command.extend(["-Sources", ",".join(sources)])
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
