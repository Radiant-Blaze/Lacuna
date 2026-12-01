from datetime import UTC, datetime
from pathlib import Path

import pytest
from fixtures.builders import (
    AuditRow,
    BundleBuilder,
    ChannelSpec,
    EventSpec,
    FileSpec,
    make_clean_bundle,
    make_event,
    make_minimal_bundle,
)

from lacuna.model.bundle import SUPPORTED_SOURCE_KINDS, load_bundle


def test_builder_writes_all_source_kinds_with_stable_hashes(tmp_path: Path) -> None:
    when = datetime(2026, 11, 30, 12, tzinfo=UTC)
    builder = BundleBuilder(tmp_path / "bundle")
    builder.add_evtx("evtx", "Security", [make_event(when, 4688, "Security")])
    builder.add_auditpol([AuditRow("Process Creation", "{GUID}", "Success")])
    builder.add_channels([ChannelSpec("Security", last_write_utc=when)])
    builder.add_host(services=[{"name": "Sysmon64", "state": "Running"}])
    builder.add_file_listing(
        "prefetch",
        "prefetch",
        [FileSpec("APP-12345678.pf", modified_utc=when)],
    )
    builder.add_reg_text("registry", "Windows Registry Editor Version 5.00\n")
    builder.add_jsonl("jsonl", [EventSpec(when, 4688, "Security")])
    builder.add_missing(source_id="optional", reason="not_requested")
    root = builder.write()
    first_manifest = (root / "manifest.json").read_bytes()
    first = load_bundle(root)
    builder.write()
    second = load_bundle(root)
    assert first.manifest_sha256 == second.manifest_sha256
    assert first_manifest == (root / "manifest.json").read_bytes()
    assert {source.kind for source in first.manifest.sources} == SUPPORTED_SOURCE_KINDS
    assert first.verified


@pytest.mark.parametrize("mode", ["byte", "hash", "size", "path", "missing"])
def test_builder_supports_integrity_tamper_modes(tmp_path: Path, mode: str) -> None:
    builder = BundleBuilder(tmp_path / mode)
    builder.add_raw_source("sample", "jsonl_events", "sources/sample.jsonl", b"{}\n")
    builder.write()
    builder.tamper("sample", mode=mode)
    if mode == "path":
        from lacuna.errors import BundleError

        with pytest.raises(BundleError):
            load_bundle(builder.root, allow_unverified=True)
    else:
        assert not load_bundle(builder.root, allow_unverified=True).verified


def test_committed_fixture_builders_create_named_synthetic_scenarios(tmp_path: Path) -> None:
    clean = make_minimal_bundle(tmp_path / "clean")
    clear = make_minimal_bundle(tmp_path / "clear", clear_security=True)
    assert load_bundle(clean).verified
    assert load_bundle(clear).verified
    assert load_bundle(make_clean_bundle(tmp_path / "baseline")).verified
