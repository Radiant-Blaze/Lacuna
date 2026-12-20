from __future__ import annotations

import pytest

from Lacuna import cli
from lacuna.errors import EXIT_INVALID_BUNDLE, SourceIntegrityError
from lacuna.ingest.orchestrator import ingest_bundle
from lacuna.model.bundle import load_bundle
from lacuna.security.limits import Limits

SOURCE_KINDS = (
    "evtx_xml",
    "auditpol_csv",
    "channels_json",
    "host_json",
    "file_listing_json",
    "reg_text",
    "jsonl_events",
)


def _verified_source(tmp_bundle, kind: str):
    tmp_bundle.add_raw_source("source", kind, "sources/source.bin", b"stable-source-bytes")
    bundle = load_bundle(tmp_bundle.write())
    source = bundle.manifest.sources[0]
    return bundle, source, bundle.root / source.path


@pytest.mark.parametrize("kind", SOURCE_KINDS)
def test_ingestion_rejects_same_size_replacement_for_each_source_kind(
    tmp_bundle, kind: str
) -> None:
    bundle, _source, path = _verified_source(tmp_bundle, kind)
    original = path.read_bytes()
    path.write_bytes(bytes([original[0] ^ 1]) + original[1:])

    assert path.stat().st_size == len(original)
    with pytest.raises(SourceIntegrityError, match="content changed after bundle verification"):
        ingest_bundle(bundle, limits=Limits())


def test_ingestion_rejects_size_change_after_verification(tmp_bundle) -> None:
    bundle, _source, path = _verified_source(tmp_bundle, "host_json")
    path.write_bytes(b"different-length-content")

    with pytest.raises(SourceIntegrityError, match="size differs from the verified manifest"):
        ingest_bundle(bundle, limits=Limits())


def test_ingestion_checks_source_bytes_when_eager_verification_is_disabled(
    tmp_bundle,
) -> None:
    tmp_bundle.add_raw_source("source", "host_json", "sources/source.bin", b"stable-source-bytes")
    bundle = load_bundle(tmp_bundle.write(), verify_hashes=False)
    path = bundle.root / bundle.manifest.sources[0].path
    original = path.read_bytes()
    path.write_bytes(bytes([original[0] ^ 1]) + original[1:])

    with pytest.raises(SourceIntegrityError, match="content changed after bundle verification"):
        ingest_bundle(bundle, limits=Limits())


def test_ingestion_rejects_source_removed_after_verification(tmp_bundle) -> None:
    bundle, _source, path = _verified_source(tmp_bundle, "host_json")
    path.unlink()

    with pytest.raises(SourceIntegrityError, match="became unavailable during ingestion"):
        ingest_bundle(bundle, limits=Limits())


def test_cli_fails_closed_without_writing_reports_after_source_replacement(
    tmp_bundle, tmp_path, monkeypatch, capsys
) -> None:
    bundle, _source, path = _verified_source(tmp_bundle, "host_json")
    original = path.read_bytes()
    path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
    monkeypatch.setattr(
        "Lacuna.cli_commands.analysis.load_bundle", lambda *_args, **_kwargs: bundle
    )
    report_dir = tmp_path / "report-output"

    result = cli.main(
        [
            "analyze",
            str(bundle.root),
            "-o",
            str(report_dir),
            "--now",
            "2026-11-30T12:00:00Z",
        ]
    )

    assert result == EXIT_INVALID_BUNDLE
    assert not report_dir.exists()
    assert "content changed after bundle verification" in capsys.readouterr().err
