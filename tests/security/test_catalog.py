from pathlib import Path

import pytest

from lacuna.analyze.expectations import load_catalog
from lacuna.errors import AnalysisError


def test_catalog_rejects_unsafe_yaml_tag(tmp_path: Path) -> None:
    path = tmp_path / "catalog.yaml"
    path.write_text("!!python/object/apply:os.system ['echo unsafe']", encoding="utf-8")
    with pytest.raises(AnalysisError, match="invalid expectation catalog YAML"):
        load_catalog(path)


def test_catalog_rejects_oversize_and_alias_cycles(tmp_path: Path) -> None:
    path = tmp_path / "catalog.yaml"
    path.write_bytes(b" " * (512 * 1024 + 1))
    with pytest.raises(AnalysisError, match="exceeds 512 KiB"):
        load_catalog(path)

    path.write_text(
        "schema: lacuna.expectations/1\nversion: '1'\nexpectations: &cycle [*cycle]\n",
        encoding="utf-8",
    )
    with pytest.raises(AnalysisError):
        load_catalog(path)
