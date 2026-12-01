import shutil
from pathlib import Path

import pytest

from lacuna.errors import BundleError
from lacuna.model.bundle import load_bundle
from lacuna.security.limits import Limits


def test_manifest_limit_is_enforced_before_parsing(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    shutil.copytree(Path("project/tests/fixtures/bundles/clean_minimal"), bundle)
    (bundle / "manifest.json").write_bytes(b" " * (1024 * 1024 + 1))
    with pytest.raises(BundleError, match="manifest.json exceeds size limit"):
        load_bundle(bundle)


def test_oversized_source_is_not_parsed(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    shutil.copytree(Path("project/tests/fixtures/bundles/clean_minimal"), bundle)
    with pytest.raises(BundleError, match="integrity"):
        load_bundle(bundle, limits=Limits(source_bytes=1))
