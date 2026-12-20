import argparse

from Lacuna.cli_commands._support import _usage_error
from lacuna.collect import DEFAULT_CHANNELS, SOURCE_FAMILIES, run_collect
from lacuna.util.time import parse_utc


def _parse_selection(
    value: str, label: str, allowed: tuple[str, ...] | None = None
) -> tuple[str, ...]:
    selected = tuple(part.strip() for part in value.split(","))
    if not value.strip() or any(not item for item in selected):
        raise ValueError(f"{label} selection must not be empty or contain empty entries")
    canonical = {item.casefold(): item for item in allowed} if allowed is not None else None
    if allowed is not None:
        assert canonical is not None
        invalid = sorted({item for item in selected if item.casefold() not in canonical})
        if invalid:
            raise ValueError(f"unsupported {label}: {', '.join(invalid)}")
        selected = tuple(canonical[item.casefold()] for item in selected)
    unique: list[str] = []
    seen: set[str] = set()
    for item in selected:
        folded = item.casefold()
        if folded not in seen:
            unique.append(item)
            seen.add(folded)
    return tuple(unique)


def _collect(args: argparse.Namespace) -> int:
    try:
        start = parse_utc(args.start)
        end = parse_utc(args.end)
    except ValueError as exc:
        return _usage_error(str(exc))
    if start >= end:
        return _usage_error("start must be before end")
    try:
        channels = (
            DEFAULT_CHANNELS
            if args.channels is None
            else _parse_selection(args.channels, "channel")
        )
        sources = (
            None
            if args.sources is None
            else _parse_selection(args.sources, "source family", SOURCE_FAMILIES)
        )
    except ValueError as exc:
        return _usage_error(str(exc))
    if not channels:
        return _usage_error("at least one channel is required")
    return run_collect(
        out_dir=args.out,
        start=start,
        end=end,
        channels=channels,
        sources=sources,
        max_events_per_channel=args.max_events_per_channel,
        dry_run=args.dry_run,
    )
