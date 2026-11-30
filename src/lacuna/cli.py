import argparse
import json
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from lacuna import __version__
from lacuna.errors import EXIT_USAGE, LacunaError
from lacuna.model.bundle import LoadedBundle, load_bundle
from lacuna.util.time import format_utc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lacuna",
        description="Evidence trust analysis for Windows DFIR bundles.",
    )
    parser.add_argument("--debug", action="store_true", help="show tracebacks for internal errors")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI color output")
    parser.add_argument(
        "--version",
        action="version",
        version=f"lacuna {__version__}",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("version", help="print the Lacuna version")
    verify_parser = commands.add_parser("verify", help="verify a bundle's manifest and sources")
    verify_parser.add_argument("bundle", type=Path)
    verify_parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    return parser


def _verify_json(bundle: LoadedBundle) -> str:
    document: dict[str, Any] = {
        "schema": "lacuna.verify/1",
        "bundle_id": bundle.manifest.bundle_id,
        "manifest_sha256": bundle.manifest_sha256,
        "verified": bundle.verified,
        "issues": [
            {
                "source_id": issue.source_id,
                "code": issue.code,
                "message": issue.message,
                "expected": issue.expected,
                "actual": issue.actual,
            }
            for issue in bundle.integrity_errors
        ],
    }
    return json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def _verify_text(bundle: LoadedBundle) -> str:
    manifest = bundle.manifest
    verified_source_ids = {
        issue.source_id for issue in bundle.integrity_errors if issue.source_id is not None
    }
    verified_count = len(manifest.sources) - len(verified_source_ids)
    lines = [
        f"Bundle: {manifest.bundle_id}",
        f"Schema: {manifest.schema}",
        f"Host:   {manifest.host.get('name') or 'unknown'}",
    ]
    if manifest.window is None:
        lines.append("Window: not specified")
    else:
        assert manifest.window.start_utc is not None
        assert manifest.window.end_utc is not None
        lines.append(
            "Window: "
            f"{format_utc(manifest.window.start_utc)} .. "
            f"{format_utc(manifest.window.end_utc)} (explicit)"
        )
    lines.extend(
        [
            f"Manifest SHA-256: {bundle.manifest_sha256}",
            f"Sources: {len(manifest.sources)} ({verified_count} verified)",
        ]
    )
    for issue in bundle.integrity_errors:
        lines.append(f"FAIL  {issue.source_id or 'bundle'}  {issue.code}")
        if issue.expected is not None:
            lines.append(f"      expected  {issue.expected}")
        if issue.actual is not None:
            lines.append(f"      actual    {issue.actual}")
    if bundle.integrity_errors:
        lines.extend(
            [
                "Result: FAILED",
                "Hint: if this is a lab copy, analysis can continue with --allow-unverified;",
                "      the affected source will be reported as untrusted (LAC-EV-014).",
            ]
        )
    else:
        lines.append("Result: OK")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1

    if args.command == "version":
        print(f"lacuna {__version__}")
        return 0

    if args.command == "verify":
        try:
            bundle = load_bundle(args.bundle, allow_unverified=True)
        except LacunaError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return exc.exit_code
        except Exception as exc:
            if args.debug:
                traceback.print_exc()
            else:
                print(f"error: internal failure: {exc}", file=sys.stderr)
            return 4
        print(_verify_json(bundle) if args.json else _verify_text(bundle), end="")
        return 3 if bundle.integrity_errors else 0

    print("error: unsupported command", file=sys.stderr)
    return EXIT_USAGE
