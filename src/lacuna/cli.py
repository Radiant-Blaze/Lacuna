import argparse
import contextlib
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import cast

from lacuna import __version__
from lacuna.cli_commands._support import _usage_error
from lacuna.cli_commands.analysis import _analyze, _sources
from lacuna.cli_commands.catalog import _catalog
from lacuna.cli_commands.collect import _collect
from lacuna.cli_commands.explain import _explain
from lacuna.cli_commands.verify import verify_command


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def _command_parser(
    commands: argparse._SubParsersAction,
    name: str,
    short_help: str,
    behavior: str,
    example: str,
) -> argparse.ArgumentParser:
    details = (
        f"{behavior}\n\nExample:\n  {example}\n\n"
        "Details: project/docs/handbook.md#cli-and-report-ux"
    )
    return cast(
        argparse.ArgumentParser,
        commands.add_parser(
            name,
            help=short_help,
            description=details,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lacuna",
        description="Evidence trust analysis for Windows DFIR bundles.",
    )
    parser.add_argument("--debug", action="store_true", help="show tracebacks for internal errors")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI color output")
    parser.add_argument("--version", action="version", version=f"lacuna {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    _command_parser(
        commands,
        "version",
        "print the Lacuna version",
        "Reads: installed package version. Writes: version to stdout. Exit 0 on success.",
        "lacuna version",
    )

    verify = _command_parser(
        commands,
        "verify",
        "verify a bundle's manifest and sources",
        (
            "Reads: bundle manifest and listed sources. Writes: verification results to stdout; "
            "no files. Exit 0 if clean, 2 on usage error, 3 if invalid."
        ),
        "lacuna verify project/tests/fixtures/bundles/clean_minimal",
    )
    verify.add_argument("bundle", type=Path)
    verify.add_argument("--json", action="store_true")

    sources = _command_parser(
        commands,
        "sources",
        "print the source-trust inventory",
        (
            "Reads: a Lacuna bundle and optional catalog. Writes: source inventory to stdout; "
            "no files. Exit 0 on success, 2 on usage error, 3 for invalid bundle, "
            "4 on internal error."
        ),
        "lacuna sources case-042 --json",
    )
    sources.add_argument("bundle", type=Path)
    sources.add_argument("--json", action="store_true")
    sources.add_argument("--allow-unverified", action="store_true")
    sources.add_argument("--now")
    sources.add_argument("--catalog", type=Path)
    sources.add_argument("--max-events", type=_positive_int)
    sources.add_argument("--max-source-mb", type=_positive_int)

    analyze = _command_parser(
        commands,
        "analyze",
        "analyze a bundle and write reports",
        (
            "Reads: bundle sources and optional catalog. Writes: selected reports in -o DIR. "
            "Exit 0 on success, 2 on usage error, 3 for invalid bundle, 4 on internal error, "
            "10 when --fail-on matches."
        ),
        "lacuna analyze case-042 -o out --now 2026-11-30T12:00:00Z --fail-on high",
    )
    analyze.add_argument("bundle", type=Path)
    analyze.add_argument("-o", "--out", type=Path, required=True)
    analyze.add_argument("--format", dest="formats", default="json,md,html")
    analyze.add_argument("--now")
    analyze.add_argument(
        "--fail-on", choices=("none", "low", "medium", "high", "critical"), default="none"
    )
    analyze.add_argument("--allow-unverified", action="store_true")
    analyze.add_argument("--catalog", type=Path)
    analyze.add_argument("--max-events", type=_positive_int)
    analyze.add_argument("--max-source-mb", type=_positive_int)

    explain = _command_parser(
        commands,
        "explain",
        "explain one finding from a report",
        (
            "Reads: report.json. Writes: the selected finding to stdout; no files. "
            "Exit 0 on success, 2 for an unknown finding or invalid report."
        ),
        "lacuna explain out/report.json LAC-EV-001:1c3e85b591ca",
    )
    explain.add_argument("report", type=Path)
    explain.add_argument("instance_id")
    explain.add_argument("--json", action="store_true")

    catalog = _command_parser(
        commands,
        "catalog",
        "print the expectation and finding catalogs",
        (
            "Reads: built-in catalog or the optional catalog file. Writes: catalog to stdout; "
            "no files. Exit 0 on success, 2 on usage error, 4 for invalid catalog or "
            "internal error."
        ),
        "lacuna catalog --json",
    )
    catalog.add_argument("--json", action="store_true")
    catalog.add_argument("--catalog", type=Path)

    collect = _command_parser(
        commands,
        "collect",
        "collect a read-only Windows bundle",
        (
            "Reads: selected host event channels. Writes: a bundle under --out, unless --dry-run. "
            "Exit 0 on success, 2 on usage error or unsupported platform, 4 on collection failure."
        ),
        (
            "lacuna collect --out case-042 --start 2026-11-23T00:00:00Z "
            "--end 2026-11-30T00:00:00Z --dry-run"
        ),
    )
    collect.add_argument("--out", type=Path, required=True)
    collect.add_argument("--start", required=True)
    collect.add_argument("--end", required=True)
    collect.add_argument(
        "--sources",
        help="comma-separated source families; omitted preserves legacy all-source collection",
    )
    collect.add_argument(
        "--channels",
        help="comma-separated event channels; omitted selects the legacy channel defaults",
    )
    collect.add_argument("--max-events-per-channel", type=_positive_int, default=200000)
    collect.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(AttributeError, LookupError, OSError):
                reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1

    if args.command == "version":
        print(f"lacuna {__version__}")
        return 0
    if args.command == "verify":
        return verify_command(args)
    if args.command == "sources":
        return _sources(args)
    if args.command == "analyze":
        return _analyze(args)
    if args.command == "explain":
        return _explain(args)
    if args.command == "catalog":
        return _catalog(args)
    if args.command == "collect":
        return _collect(args)
    return _usage_error("unsupported command")
