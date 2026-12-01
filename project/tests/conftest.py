from datetime import UTC, datetime
from pathlib import Path

import pytest
from fixtures.builders import BundleBuilder


@pytest.fixture
def fixed_now() -> datetime:
    return datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


@pytest.fixture
def clean_bundle() -> Path:
    return Path(__file__).parent / "fixtures" / "bundles" / "clean_minimal"


@pytest.fixture
def tmp_bundle(tmp_path: Path) -> BundleBuilder:
    return BundleBuilder(tmp_path / "bundle")
