import json
from pathlib import Path

import pytest
from fixtures.builders import BundleBuilder

from lacuna.errors import BundleError, IntegrityError
from lacuna.model.bundle import load_bundle
from lacuna.security.limits import Limits
from lacuna.util.hashing import sha256_bytes


def build_valid(root: Path) -> BundleBuilder:
    builder = BundleBuilder(root)
    builder.add_raw_source("sample", "jsonl_events", "sources/sample.jsonl", b"{}\n")
    builder.write()
    return builder


def read_manifest(root: Path) -> dict[str, object]:
    return json.loads((root / "manifest.json").read_text(encoding="utf-8"))


def write_manifest(root: Path, manifest: dict[str, object]) -> None:
    (root / "manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )


def test_clean_bundle_verifies_and_manifest_hash_is_stable(clean_bundle: Path) -> None:
    loaded = load_bundle(clean_bundle)
    second_load = load_bundle(clean_bundle)
    raw_hash = sha256_bytes((clean_bundle / "manifest.json").read_bytes())
    assert loaded.verified is True
    assert loaded.integrity_errors == ()
    assert loaded.manifest_sha256 == raw_hash == second_load.manifest_sha256
    assert loaded.manifest.window is not None
    assert len(loaded.manifest.sources) == 10


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda doc: doc.pop("host"), "missing required fields"),
        (lambda doc: doc.update(host=[]), "host must be an object"),
        (lambda doc: doc.update(schema="lacuna.bundle/2"), "unsupported manifest schema"),
    ],
)
def test_manifest_required_fields_types_and_schema_are_validated(
    tmp_path: Path, mutate: object, message: str
) -> None:
    root = tmp_path / "bundle"
    build_valid(root)
    manifest = read_manifest(root)
    mutate(manifest)  # type: ignore[operator]
    write_manifest(root, manifest)
    with pytest.raises(BundleError, match=message):
        load_bundle(root, allow_unverified=True)


def test_manifest_rejects_duplicate_keys_nan_oversize_and_invalid_source_entries(
    tmp_path: Path,
) -> None:
    root = tmp_path / "bundle"
    build_valid(root)
    (root / "manifest.json").write_text(
        '{"schema":"lacuna.bundle/1","schema":"lacuna.bundle/1"}', encoding="utf-8"
    )
    with pytest.raises(BundleError, match="duplicate JSON key"):
        load_bundle(root)

    builder_root = tmp_path / "nan"
    build_valid(builder_root)
    manifest = read_manifest(builder_root)
    manifest["host"] = {"invalid": float("nan")}
    write_manifest(builder_root, manifest)
    with pytest.raises(BundleError, match="non-finite"):
        load_bundle(builder_root)

    with pytest.raises(BundleError, match="size limit"):
        load_bundle(tmp_path / "nan", limits=Limits(manifest_bytes=8))

    for label, change, error in (
        ("duplicate", lambda doc: doc["sources"].append(doc["sources"][0]), "duplicate source id"),
        (
            "kind",
            lambda doc: doc["sources"][0].update(kind="evtx_binary"),
            "unsupported source kind",
        ),
        ("size", lambda doc: doc["sources"][0].update(size="1"), "non-negative integer"),
    ):
        target = tmp_path / label
        build_valid(target)
        document = read_manifest(target)
        change(document)
        write_manifest(target, document)
        with pytest.raises(BundleError, match=error):
            load_bundle(target, allow_unverified=True)


def test_manifest_timestamps_and_limit_issues_fail_safely(tmp_path: Path) -> None:
    root = tmp_path / "bad-time"
    build_valid(root)
    manifest = read_manifest(root)
    manifest["created_utc"] = "not-a-time"
    write_manifest(root, manifest)
    with pytest.raises(BundleError, match="timezone-aware ISO 8601"):
        load_bundle(root, allow_unverified=True)

    limited_root = tmp_path / "limited"
    build_valid(limited_root)
    loaded = load_bundle(
        limited_root,
        allow_unverified=True,
        limits=Limits(source_bytes=1, total_source_bytes=2),
    )
    assert not loaded.verified
    assert "source_size_limit" in {issue.code for issue in loaded.integrity_errors}


def test_manifest_accepts_explicit_collector_selection_and_outcomes(tmp_path: Path) -> None:
    root = tmp_path / "scoped"
    build_valid(root)
    manifest = read_manifest(root)
    families = [
        "event-logs",
        "audit-policy",
        "channel-state",
        "host-metadata",
        "service-metadata",
        "defender-metadata",
        "registry-policy",
        "prefetch-metadata",
    ]
    manifest["collection"].update(
        {
            "complete": False,
            "selection": {
                "mode": "explicit",
                "requested_source_families": ["event-logs"],
                "selected_source_families": ["event-logs"],
                "excluded_source_families": families[1:],
                "selected_event_channels": ["Microsoft-Windows-TaskScheduler/Operational"],
                "excluded_default_event_channels": ["Security"],
            },
            "outcomes": [
                {"source_family": "event-logs", "state": "collected_successfully"},
                {
                    "source_family": "prefetch-metadata",
                    "state": "not_selected",
                    "reason": "not_requested",
                },
            ],
        }
    )
    write_manifest(root, manifest)

    loaded = load_bundle(root)

    assert loaded.manifest.collection["complete"] is False
    assert loaded.manifest.collection["selection"]["selected_source_families"] == ["event-logs"]


def test_manifest_rejects_invalid_collector_selection_partition(tmp_path: Path) -> None:
    root = tmp_path / "bad-selection"
    build_valid(root)
    manifest = read_manifest(root)
    manifest["collection"]["selection"] = {
        "mode": "explicit",
        "requested_source_families": ["event-logs"],
        "selected_source_families": ["event-logs"],
        "excluded_source_families": [],
        "selected_event_channels": [],
        "excluded_default_event_channels": [],
    }
    write_manifest(root, manifest)

    with pytest.raises(BundleError, match="partition all source families"):
        load_bundle(root, allow_unverified=True)


@pytest.mark.parametrize(
    ("mode", "code"),
    [
        ("byte", "hash_mismatch"),
        ("size", "size_mismatch"),
        ("missing", "missing_file"),
    ],
)
def test_integrity_issues_fail_closed_and_are_returned_when_allowed(
    tmp_path: Path, mode: str, code: str
) -> None:
    builder = build_valid(tmp_path / mode)
    builder.tamper("sample", mode=mode)
    with pytest.raises(IntegrityError):
        load_bundle(builder.root)
    loaded = load_bundle(builder.root, allow_unverified=True)
    assert loaded.verified is False
    assert code in {issue.code for issue in loaded.integrity_errors}


def test_invalid_path_fails_before_outside_source_is_opened(tmp_path: Path, monkeypatch) -> None:
    outside = tmp_path / "outside.jsonl"
    outside.write_bytes(b"synthetic canary")
    root = tmp_path / "bundle"
    build_valid(root)
    manifest = read_manifest(root)
    manifest["sources"][0]["path"] = "../outside.jsonl"
    write_manifest(root, manifest)

    def forbidden_hash(path: Path) -> str:
        raise AssertionError(f"attempted source read: {path}")

    monkeypatch.setattr("lacuna.model.bundle.sha256_file", forbidden_hash)
    with pytest.raises(BundleError, match="source path"):
        load_bundle(root, allow_unverified=True)
    assert outside.read_bytes() == b"synthetic canary"
