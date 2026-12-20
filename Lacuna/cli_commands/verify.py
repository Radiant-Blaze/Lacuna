import argparse
import json
import sys
import traceback
from typing import Any

from Lacuna.cli_commands._support import _safe_text
from lacuna.errors import EXIT_INVALID_BUNDLE, LacunaError
from lacuna.model.bundle import LoadedBundle, load_bundle
from lacuna.util.time import format_utc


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
    failed = {issue.source_id for issue in bundle.integrity_errors if issue.source_id}
    verified_count = len(manifest.sources) - len(failed)
    lines = [
        f"Bundle: {_safe_text(manifest.bundle_id)}",
        f"Schema: {_safe_text(manifest.schema)}",
        f"Host:   {_safe_text(manifest.host.get('name') or 'unknown')}",
    ]
    if manifest.window is None:
        lines.append("Window: not specified")
    else:
        start = manifest.window.start_utc
        end = manifest.window.end_utc
        lines.append(
            f"Window: {format_utc(start)} .. {format_utc(end)} (explicit)"
            if start is not None and end is not None
            else "Window: not specified"
        )
    lines.append(f"Manifest SHA-256: {bundle.manifest_sha256}")
    lines.append(f"Sources: {len(manifest.sources)} ({verified_count} verified)")
    for issue in bundle.integrity_errors:
        lines.append(f"FAIL  {_safe_text(issue.source_id or 'bundle')}  {_safe_text(issue.code)}")
        if issue.expected is not None:
            lines.append(f"      expected  {_safe_text(issue.expected)}")
        if issue.actual is not None:
            lines.append(f"      actual    {_safe_text(issue.actual)}")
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


def verify_command(args: argparse.Namespace) -> int:
    try:
        bundle = load_bundle(args.bundle, allow_unverified=True)
    except LacunaError as exc:
        print(f"error: {_safe_text(exc)}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        else:
            print(f"error: internal failure: {_safe_text(exc)}", file=sys.stderr)
        return 4
    print(_verify_json(bundle) if args.json else _verify_text(bundle), end="")
    return EXIT_INVALID_BUNDLE if bundle.integrity_errors else 0
