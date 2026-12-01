import argparse

from lacuna.cli_commands._support import _usage_error
from lacuna.collect import run_collect
from lacuna.util.time import parse_utc


def _collect(args: argparse.Namespace) -> int:
    try:
        start = parse_utc(args.start)
        end = parse_utc(args.end)
    except ValueError as exc:
        return _usage_error(str(exc))
    if start >= end:
        return _usage_error("start must be before end")
    if args.channels:
        channels = tuple(part.strip() for part in args.channels.split(",") if part.strip())
    else:
        channels = (
            "Security",
            "System",
            "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-PowerShell/Operational",
            "PowerShellCore/Operational",
            "Microsoft-Windows-Windows Defender/Operational",
        )
    if not channels:
        return _usage_error("at least one channel is required")
    return run_collect(
        out_dir=args.out,
        start=start,
        end=end,
        channels=channels,
        max_events_per_channel=args.max_events_per_channel,
        dry_run=args.dry_run,
    )
