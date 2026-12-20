import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

from lacuna.errors import BundleError, IntegrityError
from lacuna.model.events import TimeWindow
from lacuna.security.limits import Limits
from lacuna.security.paths import (
    _REPARSE_POINT,
    check_casefold_collisions,
    safe_join,
    validate_source_path,
)
from lacuna.util.hashing import sha256_bytes, sha256_file
from lacuna.util.time import parse_utc

SUPPORTED_SOURCE_KINDS = frozenset(
    {
        "evtx_xml",
        "auditpol_csv",
        "channels_json",
        "host_json",
        "file_listing_json",
        "reg_text",
        "jsonl_events",
    }
)
_SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_COLLECTION_FAMILIES = frozenset(
    {
        "event-logs",
        "audit-policy",
        "channel-state",
        "host-metadata",
        "service-metadata",
        "defender-metadata",
        "registry-policy",
        "prefetch-metadata",
    }
)
_COLLECTION_STATES = frozenset(
    {
        "collected_successfully",
        "unavailable",
        "access_denied",
        "collection_failed",
        "unsupported",
        "not_selected",
    }
)


@dataclass(frozen=True, slots=True)
class SourceRef:
    id: str
    kind: str
    path: str
    sha256: str
    size: int
    origin: str
    collected_utc: datetime
    channel: str | None
    metadata: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class IntegrityIssue:
    source_id: str | None
    code: str
    message: str
    expected: str | None
    actual: str | None


@dataclass(frozen=True, slots=True)
class Manifest:
    schema: str
    bundle_id: str
    created_utc: datetime
    tool: Mapping[str, str]
    host: Mapping[str, Any]
    window: TimeWindow | None
    sources: tuple[SourceRef, ...]
    collection: Mapping[str, Any]
    raw_sha256: str
    raw: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class LoadedBundle:
    root: Path
    manifest: Manifest
    manifest_sha256: str
    verified: bool
    integrity_errors: tuple[IntegrityIssue, ...]


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BundleError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise BundleError(f"non-finite JSON number is not allowed: {value}")


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BundleError(f"{label} must be an object")
    return value


def _string(value: Any, label: str, *, max_length: int | None = None) -> str:
    if not isinstance(value, str):
        raise BundleError(f"{label} must be a string")
    if max_length is not None and len(value) > max_length:
        raise BundleError(f"{label} exceeds {max_length} characters")
    return value


def _parse_window(value: Any) -> TimeWindow | None:
    if value is None:
        return None
    window = _object(value, "window")
    if "start_utc" not in window or "end_utc" not in window:
        raise BundleError("window requires start_utc and end_utc")
    start = _utc(window["start_utc"], "window.start_utc")
    end = _utc(window["end_utc"], "window.end_utc")
    if start >= end:
        raise BundleError("window.start_utc must be earlier than window.end_utc")
    return TimeWindow(start, end, True)


def _utc(value: Any, label: str) -> datetime:
    try:
        return parse_utc(_string(value, label))
    except ValueError as exc:
        raise BundleError(f"{label} must be a timezone-aware ISO 8601 timestamp: {exc}") from exc


def _validate_collection(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    collection = _object(value, "collection")
    if "elevated" in collection and not (
        isinstance(collection["elevated"], bool) or collection["elevated"] is None
    ):
        raise BundleError("collection.elevated must be a boolean or null")
    for key in ("commands", "missing"):
        if key in collection and not isinstance(collection[key], list):
            raise BundleError(f"collection.{key} must be an array")
    if "commands" in collection and any(
        not isinstance(item, str) for item in collection["commands"]
    ):
        raise BundleError("collection.commands must contain strings")
    if (
        "notes" in collection
        and collection["notes"] is not None
        and not isinstance(collection["notes"], str)
    ):
        raise BundleError("collection.notes must be a string or null")
    for index, item in enumerate(collection.get("missing", [])):
        entry = _object(item, f"collection.missing[{index}]")
        if "reason" not in entry or not isinstance(entry["reason"], str):
            raise BundleError(f"collection.missing[{index}].reason must be a string")
        for key in ("source_id", "kind", "channel", "detail"):
            if key in entry and not isinstance(entry[key], str):
                raise BundleError(f"collection.missing[{index}].{key} must be a string")
        if len(entry.get("detail", "")) > 1024:
            raise BundleError(f"collection.missing[{index}].detail exceeds 1024 characters")
        allowed_reasons = {
            "channel_not_found",
            "channel_disabled",
            "unavailable",
            "access_denied",
            "collection_error",
            "not_requested",
            "unsupported",
        }
        if entry["reason"] not in allowed_reasons:
            raise BundleError(f"collection.missing[{index}].reason is unsupported")
    if "complete" in collection and not isinstance(collection["complete"], bool):
        raise BundleError("collection.complete must be a boolean")
    if "selection" in collection:
        selection = _object(collection["selection"], "collection.selection")
        mode = selection.get("mode")
        if not isinstance(mode, str) or mode not in {"legacy-default", "explicit"}:
            raise BundleError("collection.selection.mode is unsupported")
        requested = selection.get("requested_source_families")
        if mode == "legacy-default" and requested is not None:
            raise BundleError("legacy-default selection must not claim explicit requested families")
        if mode == "explicit" and not isinstance(requested, list):
            raise BundleError("explicit selection requires requested source families")
        for key in (
            "requested_source_families",
            "selected_source_families",
            "excluded_source_families",
        ):
            values = selection.get(key)
            if values is None and key == "requested_source_families" and mode == "legacy-default":
                continue
            if not isinstance(values, list) or any(
                not isinstance(item, str) or item not in _COLLECTION_FAMILIES for item in values
            ):
                raise BundleError(f"collection.selection.{key} contains an unsupported family")
            if len(values) != len(set(values)):
                raise BundleError(f"collection.selection.{key} contains duplicates")
        selected_value = selection.get("selected_source_families")
        excluded_value = selection.get("excluded_source_families")
        if not isinstance(selected_value, list) or not isinstance(excluded_value, list):
            raise BundleError("collection selection source families must be arrays")
        selected = set(selected_value)
        excluded = set(excluded_value)
        if selected & excluded or selected | excluded != _COLLECTION_FAMILIES:
            raise BundleError("collection selection must partition all source families")
        if mode == "explicit":
            if not isinstance(requested, list):
                raise BundleError("explicit selection requires requested source families")
            if set(requested) != selected:
                raise BundleError("explicit requested and selected source families must match")
        for key in ("selected_event_channels", "excluded_default_event_channels"):
            values = selection.get(key)
            if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
                raise BundleError(f"collection.selection.{key} must be an array of strings")
            if len(values) != len(set(values)):
                raise BundleError(f"collection.selection.{key} contains duplicates")
    if "outcomes" in collection:
        if not isinstance(collection["outcomes"], list):
            raise BundleError("collection.outcomes must be an array")
        for index, item in enumerate(collection["outcomes"]):
            entry = _object(item, f"collection.outcomes[{index}]")
            family = entry.get("source_family")
            state = entry.get("state")
            if not isinstance(family, str) or family not in _COLLECTION_FAMILIES:
                raise BundleError(f"collection.outcomes[{index}].source_family is unsupported")
            if not isinstance(state, str) or state not in _COLLECTION_STATES:
                raise BundleError(f"collection.outcomes[{index}].state is unsupported")
            for key in ("source_id", "channel", "reason"):
                if key in entry and not isinstance(entry[key], str):
                    raise BundleError(f"collection.outcomes[{index}].{key} must be a string")
            if "reason" in entry and entry["reason"] not in {
                "channel_not_found",
                "channel_disabled",
                "unavailable",
                "access_denied",
                "collection_error",
                "not_requested",
                "unsupported",
            }:
                raise BundleError(f"collection.outcomes[{index}].reason is unsupported")
            if state == "not_selected" and entry.get("reason") != "not_requested":
                raise BundleError(
                    f"collection.outcomes[{index}] has an invalid not_selected reason"
                )
    return collection


def _parse_source(value: Any, index: int) -> SourceRef:
    entry = _object(value, f"sources[{index}]")
    required = (
        "id",
        "kind",
        "path",
        "sha256",
        "size",
        "origin",
        "collected_utc",
    )
    missing = [key for key in required if key not in entry]
    if missing:
        raise BundleError(f"sources[{index}] missing required fields: {', '.join(missing)}")

    source_id = _string(entry["id"], f"sources[{index}].id")
    if not _SOURCE_ID.fullmatch(source_id):
        raise BundleError(f"invalid source id: {source_id!r}")
    kind = _string(entry["kind"], f"sources[{index}].kind")
    if kind not in SUPPORTED_SOURCE_KINDS:
        raise BundleError(f"unsupported source kind: {kind!r}")
    path = _string(entry["path"], f"sources[{index}].path")
    validate_source_path(path)
    digest = _string(entry["sha256"], f"sources[{index}].sha256")
    if not _SHA256.fullmatch(digest):
        raise BundleError(f"invalid SHA-256 for source {source_id!r}")
    size = entry["size"]
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise BundleError(f"source {source_id!r} size must be a non-negative integer")
    origin = _string(entry["origin"], f"sources[{index}].origin", max_length=4096)
    collected = _utc(entry["collected_utc"], f"sources[{index}].collected_utc")
    channel = entry.get("channel")
    if channel is not None and not isinstance(channel, str):
        raise BundleError(f"source {source_id!r} channel must be a string or null")
    metadata = entry.get("metadata", {})
    if not isinstance(metadata, dict):
        raise BundleError(f"source {source_id!r} metadata must be an object")
    if kind in {"evtx_xml", "jsonl_events"}:
        record_count = metadata.get("record_count")
        max_events = metadata.get("max_events_per_channel")
        truncated = metadata.get("collection_truncated")
        if "record_count" in metadata and (
            isinstance(record_count, bool) or not isinstance(record_count, int) or record_count < 0
        ):
            raise BundleError(f"source {source_id!r} record_count must be a non-negative integer")
        if "max_events_per_channel" in metadata and (
            isinstance(max_events, bool) or not isinstance(max_events, int) or max_events <= 0
        ):
            raise BundleError(
                f"source {source_id!r} max_events_per_channel must be a positive integer"
            )
        if "collection_truncated" in metadata and not isinstance(truncated, bool):
            raise BundleError(f"source {source_id!r} collection_truncated must be a boolean")
        if max_events is not None and record_count is not None and record_count > max_events:
            raise BundleError(f"source {source_id!r} record_count exceeds max_events_per_channel")
        if (
            truncated is True
            and max_events is not None
            and record_count is not None
            and record_count != max_events
        ):
            raise BundleError(
                f"source {source_id!r} truncated event count must equal its configured limit"
            )
    return SourceRef(
        id=source_id,
        kind=kind,
        path=path,
        sha256=digest.lower(),
        size=size,
        origin=origin,
        collected_utc=collected,
        channel=channel,
        metadata=MappingProxyType(metadata),
    )


def _parse_manifest(data: bytes) -> Manifest:
    try:
        parsed = json.loads(
            data.decode("utf-8-sig"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except BundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise BundleError(f"invalid manifest JSON: {exc}") from exc

    raw = _object(parsed, "manifest")
    required = ("schema", "bundle_id", "created_utc", "tool", "host", "sources")
    missing = [key for key in required if key not in raw]
    if missing:
        raise BundleError(f"manifest missing required fields: {', '.join(missing)}")
    schema = _string(raw["schema"], "schema")
    if schema != "lacuna.bundle/1":
        raise BundleError(f"unsupported manifest schema: {schema!r}")
    bundle_id = _string(raw["bundle_id"], "bundle_id")
    if (
        not bundle_id
        or len(bundle_id) > 128
        or any(unicodedata.category(char) == "Cc" for char in bundle_id)
    ):
        raise BundleError("bundle_id must be 1–128 characters without controls")
    created = _utc(raw["created_utc"], "created_utc")
    tool = _object(raw["tool"], "tool")
    for key in ("name", "version"):
        if key not in tool or not isinstance(tool[key], str):
            raise BundleError(f"tool.{key} must be a string")
    if any(not isinstance(key, str) or not isinstance(value, str) for key, value in tool.items()):
        raise BundleError("tool must contain only string keys and values")
    host = _object(raw["host"], "host")
    window = _parse_window(raw.get("window"))
    collection = _validate_collection(raw.get("collection", {}))
    sources_data = raw["sources"]
    if not isinstance(sources_data, list):
        raise BundleError("sources must be an array")
    sources = tuple(_parse_source(item, index) for index, item in enumerate(sources_data))
    ids = [source.id for source in sources]
    if len(set(ids)) != len(ids):
        raise BundleError("duplicate source id")
    check_casefold_collisions([source.path for source in sources])
    return Manifest(
        schema=schema,
        bundle_id=bundle_id,
        created_utc=created,
        tool=MappingProxyType(dict(tool)),
        host=MappingProxyType(host),
        window=window,
        sources=sources,
        collection=MappingProxyType(collection),
        raw_sha256=sha256_bytes(data),
        raw=MappingProxyType(raw),
    )


def _issue(
    source: SourceRef | None, code: str, message: str, expected: str | None, actual: str | None
) -> IntegrityIssue:
    return IntegrityIssue(source.id if source else None, code, message, expected, actual)


def _path_has_reparse_point(path: Path) -> bool:
    try:
        return bool(getattr(path.lstat(), "st_file_attributes", 0) & _REPARSE_POINT)
    except OSError:
        return False


def load_bundle(
    path: Path,
    *,
    verify_hashes: bool = True,
    allow_unverified: bool = False,
    limits: Limits | None = None,
) -> LoadedBundle:
    active_limits = limits or Limits()
    try:
        root = Path(path).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BundleError(f"bundle directory is unavailable: {path}") from exc
    if not root.is_dir():
        raise BundleError("bundle path must be a directory")

    manifest_path = root / "manifest.json"
    if manifest_path.is_symlink() or _path_has_reparse_point(manifest_path):
        raise BundleError("manifest.json must not be a symlink or reparse point")
    try:
        if not manifest_path.is_file():
            raise BundleError("bundle is missing manifest.json")
        manifest_size = manifest_path.stat().st_size
        if manifest_size > active_limits.manifest_bytes:
            raise BundleError(
                f"manifest.json exceeds size limit ({active_limits.manifest_bytes} bytes)"
            )
        with manifest_path.open("rb") as stream:
            raw_bytes = stream.read(active_limits.manifest_bytes + 1)
    except BundleError:
        raise
    except OSError as exc:
        raise BundleError(f"cannot read manifest.json: {exc}") from exc
    if len(raw_bytes) > active_limits.manifest_bytes:
        raise BundleError(
            f"manifest.json exceeds size limit ({active_limits.manifest_bytes} bytes)"
        )

    manifest = _parse_manifest(raw_bytes)
    paths = [validate_source_path(source.path) for source in manifest.sources]
    issues: list[IntegrityIssue] = []
    root_declared_total = sum(source.size for source in manifest.sources)
    total_limit_crossed = root_declared_total > active_limits.total_source_bytes
    if total_limit_crossed:
        issues.append(
            _issue(
                None,
                "total_size_limit",
                "Declared source bytes exceed the bundle total size limit",
                str(active_limits.total_source_bytes),
                str(root_declared_total),
            )
        )

    hashed_bytes = 0
    for source, relative in zip(manifest.sources, paths, strict=True):
        source_path = safe_join(root, relative, active_limits)
        if not source_path.exists():
            issues.append(
                _issue(source, "missing_file", "Source file is missing", source.path, None)
            )
            continue
        if not source_path.is_file():
            raise BundleError(f"source path is not a regular file: {source.path}")
        try:
            actual_size = source_path.stat().st_size
        except OSError as exc:
            issues.append(
                _issue(source, "unreadable_file", "Source file cannot be inspected", None, str(exc))
            )
            continue
        if actual_size > active_limits.source_bytes:
            issues.append(
                _issue(
                    source,
                    "source_size_limit",
                    "Source file exceeds the per-source size limit",
                    str(active_limits.source_bytes),
                    str(actual_size),
                )
            )
            continue
        if source.size != actual_size:
            issues.append(
                _issue(
                    source,
                    "size_mismatch",
                    "File size does not match the manifest",
                    str(source.size),
                    str(actual_size),
                )
            )
        if hashed_bytes + actual_size > active_limits.total_source_bytes:
            issues.append(
                _issue(
                    source,
                    "total_size_limit",
                    "Hash verification stopped at the bundle total size limit",
                    str(active_limits.total_source_bytes),
                    str(hashed_bytes + actual_size),
                )
            )
            continue
        hashed_bytes += actual_size
        if verify_hashes:
            try:
                actual_hash = sha256_file(source_path)
            except OSError as exc:
                issues.append(
                    _issue(
                        source,
                        "unreadable_file",
                        "Source file cannot be hashed",
                        None,
                        str(exc),
                    )
                )
                continue
            if actual_hash != source.sha256:
                issues.append(
                    _issue(
                        source,
                        "hash_mismatch",
                        "SHA-256 does not match the manifest",
                        source.sha256,
                        actual_hash,
                    )
                )

    all_issues = tuple(issues)
    if all_issues and not allow_unverified:
        detail = ", ".join(sorted({issue.code for issue in all_issues}))
        raise IntegrityError(f"bundle integrity verification failed: {detail}")
    return LoadedBundle(
        root=root,
        manifest=manifest,
        manifest_sha256=manifest.raw_sha256,
        verified=verify_hashes and not all_issues,
        integrity_errors=all_issues,
    )
