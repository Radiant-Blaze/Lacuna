import argparse
import json
import sys
import traceback
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from lacuna import __version__
from lacuna.analyze.base import AnalysisOptions
from lacuna.analyze.engine import analyze_bundle
from lacuna.analyze.expectations import load_catalog
from lacuna.analyze.findings_catalog import FINDING_DEFS
from lacuna.collect import run_collect
from lacuna.errors import (
    EXIT_FINDINGS,
    EXIT_INVALID_BUNDLE,
    EXIT_USAGE,
    LacunaError,
)
from lacuna.ingest.orchestrator import ingest_bundle
from lacuna.model.bundle import LoadedBundle, SourceRef, load_bundle
from lacuna.report.base import write_reports
from lacuna.security.limits import Limits
from lacuna.security.text import excerpt, strip_ansi, strip_control
from lacuna.util.time import format_utc, parse_utc


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def _safe_text(value: object, limit: int = 200) -> str:
    return excerpt(strip_control(strip_ansi(str(value))), limit)


def _usage_error(message: str) -> int:
    print(f"error: {_safe_text(message)}", file=sys.stderr)
    print("Try 'lacuna <command> --help'.", file=sys.stderr)
    return EXIT_USAGE


def _command_parser(
    commands: argparse._SubParsersAction,
    name: str,
    short_help: str,
    behavior: str,
    example: str,
) -> argparse.ArgumentParser:
    details = (
        f"{behavior}\n\n"
        f"Example:\n  {example}\n\n"
        "Details: docs/06-cli-ux.md"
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
        "lacuna verify tests/fixtures/bundles/clean_minimal",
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
    collect.add_argument("--channels")
    collect.add_argument("--max-events-per-channel", type=_positive_int, default=200000)
    collect.add_argument("--dry-run", action="store_true")
    return parser


def _limits(args: argparse.Namespace) -> Limits:
    limits = Limits()
    values: dict[str, int] = {}
    if getattr(args, "max_events", None) is not None:
        values["events_total"] = args.max_events
    if getattr(args, "max_source_mb", None) is not None:
        values["source_bytes"] = args.max_source_mb * 1024 * 1024
    return replace(limits, **values)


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


def _parse_formats(text: str) -> tuple[str, ...]:
    raw = text.strip()
    if not raw:
        raise ValueError("--format must contain one or more formats")
    selected: list[str] = []
    for item in raw.split(","):
        name = item.strip()
        if not name:
            raise ValueError("--format contains an empty format")
        if name not in {"json", "md", "html"}:
            raise ValueError(f"invalid report format: {name}")
        if name not in selected:
            selected.append(name)
    return tuple(selected)


def _inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except (OSError, RuntimeError, ValueError):
        return False


class _HashableSourceRef:
    """Expose A0 SourceRef values while making A2's source-id dictionaries safe."""

    def __init__(self, source: SourceRef) -> None:
        self._source = source

    def __getattr__(self, name: str) -> Any:
        return getattr(self._source, name)

    def __hash__(self) -> int:
        return hash(self.id)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            result: bool = self.id == other
            return result
        if isinstance(other, _HashableSourceRef):
            result = self.id == other.id
            return result
        return False


def _hashable_bundle(bundle: LoadedBundle) -> LoadedBundle:
    manifest = replace(
        bundle.manifest,
        sources=cast(
            tuple[SourceRef, ...],
            tuple(_HashableSourceRef(source) for source in bundle.manifest.sources),
        ),
    )
    return replace(bundle, manifest=manifest)


def _analyze(args: argparse.Namespace) -> int:
    try:
        formats = _parse_formats(args.formats)
    except ValueError as exc:
        return _usage_error(str(exc))
    try:
        now = _parse_now(args.now)
    except ValueError as exc:
        return _usage_error(str(exc))
    if _inside(args.out, args.bundle):
        return _usage_error("output directory must not be inside the bundle")

    limits = _limits(args)
    try:
        bundle = load_bundle(
            args.bundle,
            allow_unverified=args.allow_unverified,
            limits=limits,
        )
    except LacunaError as exc:
        if exc.exit_code == EXIT_INVALID_BUNDLE:
            print(f"error: {_safe_text(exc)}", file=sys.stderr)
            if isinstance(getattr(exc, "issues", None), tuple):
                pass
        else:
            print(f"error: {_safe_text(exc)}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        else:
            print(f"error: analysis failed: {_safe_text(exc)}", file=sys.stderr)
        return 4

    try:
        ingested = ingest_bundle(bundle, limits=limits)
        options = AnalysisOptions(
            now_utc=now,
            limits=limits,
            catalog_path=args.catalog,
        )
        report = analyze_bundle(_hashable_bundle(bundle), ingested, options=options)
        write_reports(
            report,
            args.out,
            formats,
            bundle_root=bundle.root,
        )
    except LacunaError as exc:
        print(f"error: {_safe_text(exc)}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        else:
            print(f"error: analysis failed: {_safe_text(exc)}", file=sys.stderr)
        return 4

    print("Lacuna 0.1.0 — evidence trust assessment")
    host = _safe_text(report.host.get("name") or "unknown")
    verification = "verified" if report.bundle_verified else "unverified"
    print(f"Bundle: {_safe_text(args.bundle)} (id {report.bundle_id}, {verification})")
    print(f"Host:   {host}")
    if report.window.explicit and report.window.start_utc and report.window.end_utc:
        print(
            f"Window: {format_utc(report.window.start_utc)} .. "
            f"{format_utc(report.window.end_utc)} (explicit)"
        )
    else:
        print("Window: indeterminate")
    states = report.summary.sources_by_state
    counts = report.summary.findings_by_severity
    print(
        f"Sources: {report.summary.sources_total} | "
        f"trusted {states.get('trusted', 0)} | degraded {states.get('degraded', 0)} | "
        f"suppressed {states.get('suppressed', 0)} | unavailable {states.get('unavailable', 0)}"
    )
    print(
        f"Findings: {report.summary.findings_total} | "
        f"critical {counts.get('critical', 0)} | high {counts.get('high', 0)} | "
        f"medium {counts.get('medium', 0)} | low {counts.get('low', 0)} | "
        f"info {counts.get('info', 0)}"
    )
    if report.findings:
        print("Top judgments:")
        for index, finding in enumerate(report.findings[:3], start=1):
            print(f"  {index}. [{finding.severity.value}] {_safe_text(finding.summary, 200)}")
        if report.summary.blind_capabilities:
            print("Blind capabilities: " + ", ".join(report.summary.blind_capabilities))
    else:
        print("No trust findings were produced.")
        print("This does not establish that the host is clean.")

    rank = {"none": -1, "low": 1, "medium": 2, "high": 3, "critical": 4}
    triggered = args.fail_on != "none" and any(
        rank[finding.severity.value] >= rank[args.fail_on] for finding in report.findings
    )
    if triggered:
        print(f"FAIL: finding at or above '{args.fail_on}' (--fail-on {args.fail_on})")

    wrote: list[str] = []
    for format_name in formats:
        target = (
            args.out
            / {"json": "report.json", "md": "report.md", "html": "report.html"}[format_name]
        )
        wrote.append(str(target))
    print("Wrote: " + ", ".join(wrote))
    return EXIT_FINDINGS if triggered else 0


def _sources(args: argparse.Namespace) -> int:
    limits = _limits(args)
    try:
        now = _parse_now(args.now)
    except ValueError as exc:
        return _usage_error(str(exc))
    try:
        bundle = load_bundle(
            args.bundle,
            allow_unverified=args.allow_unverified,
            limits=limits,
        )
        ingested = ingest_bundle(bundle, limits=limits)
        report = analyze_bundle(
            _hashable_bundle(bundle),
            ingested,
            options=AnalysisOptions(
                now_utc=now,
                limits=limits,
                catalog_path=args.catalog,
            ),
        )
    except LacunaError as exc:
        print(f"error: {_safe_text(exc)}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        else:
            print(f"error: analysis failed: {_safe_text(exc)}", file=sys.stderr)
        return 4

    if args.json:
        document = {
            "schema": "lacuna.sources/1",
            "bundle_id": report.bundle_id,
            "manifest_sha256": report.manifest_sha256,
            "sources": [
                {
                    "source_id": source.source_id,
                    "kind": source.kind,
                    "channel": source.channel,
                    "state": source.state,
                    "reasons": list(source.reasons),
                    "events": source.events,
                    "first_utc": (
                        format_utc(source.first_utc) if source.first_utc is not None else None
                    ),
                    "last_utc": (
                        format_utc(source.last_utc) if source.last_utc is not None else None
                    ),
                    "parse_errors": source.parse_errors,
                }
                for source in report.sources
            ],
        }
        print(json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n", end="")
        return 0

    verification = "verified" if report.bundle_verified else "unverified"
    print(f"Bundle: {_safe_text(args.bundle)} ({verification})")
    print(f"Host:   {_safe_text(report.host.get('name') or 'unknown')}")
    if report.window.explicit and report.window.start_utc and report.window.end_utc:
        print(
            f"Window: {format_utc(report.window.start_utc)} .. "
            f"{format_utc(report.window.end_utc)} (explicit)"
        )
    else:
        print("Window: indeterminate")
    print()
    print(
        f"{'SOURCE':<24}{'KIND':<18}{'CHANNEL':<40}{'STATE':<13}"
        f"{'EVENTS':>8}{'  FIRST':<26}{'  LAST':<26}{'  ERRORS'}"
    )
    for source in report.sources:
        print(
            f"{_safe_text(source.source_id, 24):<24}"
            f"{_safe_text(source.kind, 18):<18}"
            f"{_safe_text(source.channel or '', 40):<40}"
            f"{_safe_text(source.state, 13):<13}"
            f"{source.events:>8}"
            f"{'  ' + (format_utc(source.first_utc) if source.first_utc else ''):<26}"
            f"{'  ' + (format_utc(source.last_utc) if source.last_utc else ''):<26}"
            f"{'  ' + str(source.parse_errors)}"
        )
    for source in report.sources:
        if source.reasons:
            print(f"{source.source_id}: {source.state} (" + ", ".join(source.reasons) + ")")
    return 0


def _explain(args: argparse.Namespace) -> int:
    try:
        data = json.loads(args.report.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema") != "lacuna.report/1":
            raise ValueError("invalid Lacuna report")
        findings = data.get("findings")
        if not isinstance(findings, list):
            raise ValueError("invalid Lacuna report")
        finding = next(
            (
                item
                for item in findings
                if isinstance(item, dict) and item.get("instance_id") == args.instance_id
            ),
            None,
        )
        if finding is None:
            raise ValueError(f"unknown finding instance ID: {args.instance_id}")
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        print(f"error: {_safe_text(exc)}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(finding, ensure_ascii=False, sort_keys=True, indent=2) + "\n", end="")
        return 0
    print(f"{finding.get('instance_id')} — {_safe_text(finding.get('title', ''))}")
    print(
        f"Severity: {_safe_text(finding.get('severity', ''))} | "
        f"Confidence: {_safe_text(finding.get('confidence', ''))} | "
        f"Category: {_safe_text(finding.get('category', ''))}"
    )
    print(f"Affected sources: {', '.join(finding.get('affected_sources', []))}")
    if finding.get("trust_effect") is not None:
        print(f"Trust effect: {finding.get('trust_effect')}")
    print("\nSummary")
    print(f"  {_safe_text(finding.get('summary', ''))}")
    print("\nWhy it matters")
    print(f"  {_safe_text(finding.get('why_it_matters', ''))}")
    print("\nEvidence")
    for ref in finding.get("evidence", []):
        print(
            f"  [{_safe_text(ref.get('kind', ''))}] "
            f"{_safe_text(ref.get('timestamp_utc') or '')} "
            f"{_safe_text(ref.get('source_id') or '')} {_safe_text(ref.get('ref', ''))}"
        )
        print(f"          {_safe_text(ref.get('label', ''))}")
        if ref.get("excerpt"):
            print(f"          {_safe_text(ref['excerpt'], 300)}")
    print("\nFacts")
    for key, value in sorted(finding.get("facts", {}).items()):
        print(f"  {key}: {_safe_text(value)}")
    print("\nAlternatives")
    for value in finding.get("alternatives", []):
        print(f"  - {_safe_text(value)}")
    print("\nRecommendations")
    for value in finding.get("recommendations", []):
        print(f"  - {_safe_text(value)}")
    if finding.get("attack"):
        print("\nATT&CK")
        print("  " + ", ".join(finding["attack"]))
    if finding.get("references"):
        print("\nReferences")
        for value in finding["references"]:
            print(f"  {value}")
    return 0


def _catalog(args: argparse.Namespace) -> int:
    try:
        catalog = load_catalog(args.catalog)
    except LacunaError as exc:
        print(f"error: {_safe_text(exc)}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        else:
            print(f"error: cannot load catalog: {_safe_text(exc)}", file=sys.stderr)
        return 4
    if args.json:
        document = {
            "schema": "lacuna.catalog/1",
            "catalog_version": catalog.version,
            "catalog_sha256": catalog.sha256,
            "expectations": [
                {
                    "id": item.id,
                    "kind": item.kind,
                    "title": item.title,
                    "finding": item.finding,
                }
                for item in catalog.expectations
            ],
            "findings": [
                {
                    "id": finding_id,
                    "title": definition["title"],
                    "category": (
                        definition["category"].value
                        if hasattr(definition["category"], "value")
                        else str(definition["category"])
                    ),
                    "default_severity": (
                        definition["default_severity"].value
                        if hasattr(definition["default_severity"], "value")
                        else str(definition["default_severity"])
                    ),
                    "default_confidence": (
                        definition["default_confidence"].value
                        if hasattr(definition["default_confidence"], "value")
                        else str(definition["default_confidence"])
                    ),
                }
                for finding_id, definition in sorted(FINDING_DEFS.items())
            ],
        }
        print(json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n", end="")
        return 0
    print(f"Catalog: lacuna.expectations/1 (version {catalog.version}, sha256 {catalog.sha256})")
    print(f"Expectations ({len(catalog.expectations)})")
    for item in catalog.expectations:
        finding = item.finding or "-"
        print(f"  {item.id:<20} {item.kind:<14} -> {finding:<12} {_safe_text(item.title)}")
    print(f"Finding types ({len(FINDING_DEFS)})")
    for finding_id, definition in sorted(FINDING_DEFS.items()):
        severity = getattr(definition["default_severity"], "value", definition["default_severity"])
        category = getattr(definition["category"], "value", definition["category"])
        print(f"  {finding_id}  {severity:<8} {category:<13} {_safe_text(definition['title'])}")
    return 0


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
            print(f"error: {_safe_text(exc)}", file=sys.stderr)
            return exc.exit_code
        except Exception as exc:
            if args.debug:
                traceback.print_exc()
            else:
                print(f"error: internal failure: {_safe_text(exc)}", file=sys.stderr)
            return 4
        print(_verify_json(bundle) if args.json else _verify_text(bundle), end="")
        return 3 if bundle.integrity_errors else 0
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
