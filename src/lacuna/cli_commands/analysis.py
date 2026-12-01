import argparse
import json
import sys
import traceback
from pathlib import Path

from lacuna import __version__
from lacuna.analyze.base import AnalysisOptions
from lacuna.analyze.engine import analyze_bundle
from lacuna.cli_commands._support import _limits, _parse_now, _safe_text, _usage_error
from lacuna.errors import EXIT_FINDINGS, LacunaError
from lacuna.ingest.orchestrator import ingest_bundle
from lacuna.model.bundle import load_bundle
from lacuna.report.base import write_reports
from lacuna.util.time import format_utc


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
        report = analyze_bundle(bundle, ingested, options=options)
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

    print(f"Lacuna {__version__} — evidence trust assessment")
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
            bundle,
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
