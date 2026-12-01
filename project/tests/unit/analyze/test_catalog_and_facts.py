from datetime import UTC, datetime
from pathlib import Path

from lacuna.analyze.expectations import load_catalog
from lacuna.analyze.facts import resolve_window
from lacuna.model.bundle import LoadedBundle, Manifest
from lacuna.model.events import TimeWindow
from lacuna.model.facts import FactStore
from lacuna.model.ingest import IngestedBundle


def test_catalog_has_ten_valid_expectations() -> None:
    catalog = load_catalog()
    assert catalog.version == "1"
    assert len(catalog.sha256) == 64
    assert len(tuple(catalog.expectations)) == 10
    assert catalog.expectations[0].id == "EXP-PROC-4688"


def test_inferred_window_from_events(tmp_path: Path) -> None:
    bundle_path = tmp_path / "bundle"
    bundle_path.mkdir()
    manifest = Manifest(
        "lacuna.bundle/1",
        "synthetic",
        datetime(2026, 11, 30, tzinfo=UTC),
        {"name": "lacuna-test", "version": "0.1.0"},
        {},
        None,
        (),
        {},
        "a" * 64,
        {},
    )
    bundle = LoadedBundle(bundle_path, manifest, "b" * 64, True, ())
    ingested = IngestedBundle(bundle, {}, (), (), FactStore({}), ())
    assert resolve_window(bundle, ingested) == TimeWindow(None, None, False)
