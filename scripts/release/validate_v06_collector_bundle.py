"""Validate a narrowly scoped V06 Task Scheduler collector bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from lacuna.model.bundle import BundleError, LoadedBundle, load_bundle

TASK_SCHEDULER_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"
TASK_SCHEDULER_SOURCE_ID = "evtx-task-scheduler"
_ALLOWED_FAILURES = {"access_denied", "channel_disabled", "channel_not_found"}
ExpectedOutcome = Literal["present", "unavailable", "access_denied", "any"]


class ValidationError(ValueError):
    """The collector output does not match the V06 smoke-test contract."""


@dataclass(frozen=True)
class ValidationResult:
    source_count: int
    event_count: int
    missing_reason: str | None
    source_hashes: tuple[str, ...]


def _is_reparse_point(path: Path) -> bool:
    attributes = getattr(path.lstat(), "st_file_attributes", 0)
    return path.is_symlink() or bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _event_count(path: Path) -> int:
    count = 0
    for _, element in SafeET.iterparse(path, events=("end",)):
        if element.tag.rsplit("}", 1)[-1] == "Event":
            count += 1
            element.clear()
    return count


def _validate_inventory(root: Path, bundle: LoadedBundle) -> None:
    if _is_reparse_point(root):
        raise ValidationError("bundle root must not be a reparse point")

    manifest_path = root / "manifest.json"
    sources_path = root / "sources"
    if not manifest_path.is_file() or not sources_path.is_dir():
        raise ValidationError("bundle must contain manifest.json and sources/")

    actual_root_entries = {path.name for path in root.iterdir()}
    if actual_root_entries != {"manifest.json", "sources"}:
        raise ValidationError("bundle contains files outside the approved smoke-test inventory")

    expected_files = {"manifest.json"}
    for source in bundle.manifest.sources:
        expected_files.add(source.path)

    actual_files: set[str] = set()
    for path in root.rglob("*"):
        if _is_reparse_point(path):
            raise ValidationError("bundle entries must not be reparse points")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValidationError("bundle contains an unsupported filesystem entry")
        actual_files.add(path.relative_to(root).as_posix())

    if actual_files != expected_files:
        raise ValidationError("bundle file inventory does not match manifest sources")


def _verify_source_hashes(root: Path, bundle: LoadedBundle) -> tuple[str, ...]:
    hashes: list[str] = []
    for source in bundle.manifest.sources:
        source_path = root.joinpath(*source.path.split("/"))
        digest = hashlib.sha256()
        with source_path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        actual_hash = digest.hexdigest()
        if actual_hash != source.sha256:
            raise ValidationError(f"SHA-256 mismatch for source {source.id!r}")
        if source_path.stat().st_size != source.size:
            raise ValidationError(f"size mismatch for source {source.id!r}")
        hashes.append(actual_hash)
    return tuple(hashes)


def validate_collector_bundle(
    bundle_path: Path,
    *,
    max_events: int,
    expected: ExpectedOutcome = "any",
) -> ValidationResult:
    """Validate hashes, inventory, source state, and event bounds without writing."""
    if max_events <= 0:
        raise ValueError("max_events must be positive")

    root = Path(bundle_path)
    if not root.is_dir():
        raise ValidationError("bundle path must be an existing directory")
    bundle = load_bundle(root, verify_hashes=True)
    _validate_inventory(root, bundle)

    raw_manifest = bundle.manifest.raw
    if raw_manifest.get("host") != {}:
        raise ValidationError("smoke bundle must not contain unrelated host data")

    collection = raw_manifest.get("collection", {})
    missing_items = collection.get("missing", [])
    if not isinstance(missing_items, list):
        raise ValidationError("collection.missing must be an array")
    if any(item.get("source_id") != TASK_SCHEDULER_SOURCE_ID for item in missing_items):
        raise ValidationError("smoke bundle contains unrelated missing-source records")
    commands = collection.get("commands", [])
    allowed_commands = {"Get-WinEvent -ListLog", "Get-WinEvent -FilterHashtable"}
    if not isinstance(commands, list) or any(
        command not in allowed_commands for command in commands
    ):
        raise ValidationError("smoke bundle records commands outside the approved scope")

    sources = bundle.manifest.sources
    if any(source.id != TASK_SCHEDULER_SOURCE_ID for source in sources):
        raise ValidationError("smoke bundle contains unrelated evidence sources")

    source_hashes = _verify_source_hashes(root, bundle)
    missing = [item for item in missing_items if item.get("source_id") == TASK_SCHEDULER_SOURCE_ID]

    if sources:
        if missing:
            raise ValidationError("Task Scheduler cannot be both present and missing")
        source = sources[0]
        if source.kind != "evtx_xml" or source.channel != TASK_SCHEDULER_CHANNEL:
            raise ValidationError("Task Scheduler source kind or channel is incorrect")
        if source.path != "sources/evtx-task-scheduler.xml":
            raise ValidationError("Task Scheduler source path is not canonical")

        metadata = source.metadata
        if metadata.get("max_events_per_channel") != max_events:
            raise ValidationError("manifest event limit does not match the requested cap")
        record_count = metadata.get("record_count")
        truncated = metadata.get("collection_truncated")
        if not isinstance(record_count, int) or isinstance(record_count, bool):
            raise ValidationError("Task Scheduler record_count is invalid")
        if record_count > max_events:
            raise ValidationError("Task Scheduler record_count exceeds the configured cap")
        if not isinstance(truncated, bool):
            raise ValidationError("Task Scheduler truncation state is invalid")
        if truncated and record_count != max_events:
            raise ValidationError("truncated output must reach the configured event cap")
        actual_event_count = _event_count(root.joinpath(*source.path.split("/")))
        if actual_event_count != record_count:
            raise ValidationError("Task Scheduler XML event count disagrees with the manifest")
        if expected in {"unavailable", "access_denied"}:
            raise ValidationError("expected a missing Task Scheduler source")
        return ValidationResult(1, actual_event_count, None, source_hashes)

    if len(missing) != 1:
        raise ValidationError("bundle must report exactly one Task Scheduler collection state")
    reason = missing[0].get("reason")
    if reason not in _ALLOWED_FAILURES:
        raise ValidationError("Task Scheduler failure reason is unsupported")
    if missing[0].get("channel") != TASK_SCHEDULER_CHANNEL:
        raise ValidationError("missing-source record names the wrong event channel")
    if expected == "present":
        raise ValidationError("expected a collected Task Scheduler source")
    if expected == "unavailable" and reason not in {"channel_not_found", "channel_disabled"}:
        raise ValidationError("expected an unavailable or disabled Task Scheduler channel")
    if expected == "access_denied" and reason != "access_denied":
        raise ValidationError("expected an access_denied Task Scheduler state")
    return ValidationResult(0, 0, reason, source_hashes)


def _semantic_manifest(bundle_path: Path) -> str:
    document = json.loads((bundle_path / "manifest.json").read_text(encoding="utf-8-sig"))
    document.pop("bundle_id", None)
    document.pop("created_utc", None)
    for source in document.get("sources", []):
        source.pop("collected_utc", None)
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compare_collector_bundles(first: Path, second: Path) -> bool:
    """Compare stable manifest fields and source hashes, excluding generated timestamps."""
    if first.resolve() == second.resolve():
        raise ValueError("comparison bundles must be different directories")
    return _semantic_manifest(first) == _semantic_manifest(second)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="collector bundle directory")
    parser.add_argument("--max-events", type=int, default=20)
    parser.add_argument(
        "--expect",
        choices=("present", "unavailable", "access_denied", "any"),
        default="any",
    )
    parser.add_argument("--compare-to", type=Path, help="second run for stable-output comparison")
    args = parser.parse_args(argv)

    try:
        result = validate_collector_bundle(
            args.bundle,
            max_events=args.max_events,
            expected=args.expect,
        )
        if args.compare_to is not None:
            validate_collector_bundle(
                args.compare_to,
                max_events=args.max_events,
                expected=args.expect,
            )
            if not compare_collector_bundles(args.bundle, args.compare_to):
                raise ValidationError("stable bundle contents differ between repeated runs")
    except (
        BundleError,
        DefusedXmlException,
        OSError,
        ParseError,
        ValidationError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:
        print(f"V06 bundle validation failed: {exc}")
        return 1

    print(f"V06 bundle validation passed: {result.source_count} Task Scheduler source(s)")
    print(f"SHA-256 verified for {len(result.source_hashes)} collected file(s)")
    print(f"Task Scheduler event count: {result.event_count}")
    if result.missing_reason is not None:
        print(f"Task Scheduler collection state: {result.missing_reason}")
    if args.compare_to is not None:
        print("Stable output comparison passed (generated identifiers/timestamps excluded)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
