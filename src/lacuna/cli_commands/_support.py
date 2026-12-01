import argparse
import sys
from dataclasses import replace
from datetime import UTC, datetime

from lacuna.errors import EXIT_USAGE
from lacuna.security.limits import Limits
from lacuna.security.text import excerpt, strip_ansi, strip_control
from lacuna.util.time import parse_utc


def _safe_text(value: object, limit: int = 200) -> str:
    return excerpt(strip_control(strip_ansi(str(value))), limit)


def _usage_error(message: str) -> int:
    print(f"error: {_safe_text(message)}", file=sys.stderr)
    print("Try 'lacuna <command> --help'.", file=sys.stderr)
    return EXIT_USAGE


def _limits(args: argparse.Namespace) -> Limits:
    limits = Limits()
    values: dict[str, int] = {}
    if getattr(args, "max_events", None) is not None:
        values["events_total"] = args.max_events
    if getattr(args, "max_source_mb", None) is not None:
        values["source_bytes"] = args.max_source_mb * 1024 * 1024
    return replace(limits, **values)


def _parse_now(text: str | None) -> datetime:
    if text is None:
        return datetime.now(UTC)
    try:
        value = parse_utc(text)
    except ValueError as exc:
        raise ValueError(f"--now must be a timezone-aware ISO 8601 timestamp: {exc}") from exc
    if value.tzinfo is None:
        raise ValueError("--now must be a timezone-aware ISO 8601 timestamp")
    return value
