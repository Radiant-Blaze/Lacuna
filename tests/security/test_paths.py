from pathlib import Path

import pytest

from lacuna.errors import BundleError
from lacuna.security.paths import check_casefold_collisions, validate_source_path


@pytest.mark.parametrize(
    "value",
    [
        "../outside",
        "/absolute",
        "C:/absolute",
        r"C:\\absolute",
        r"\\server\share",
        "a.txt:stream",
        "CON",
        "NUL",
        "sources/trailing.",
        "sources/trailing ",
    ],
)
def test_hostile_manifest_path_is_rejected(value: str) -> None:
    with pytest.raises(BundleError):
        validate_source_path(value)


def test_casefold_path_collision_is_rejected() -> None:
    with pytest.raises(BundleError, match="collision"):
        check_casefold_collisions(["sources/A.xml", "sources/a.xml"])


def test_symlinked_source_is_rejected_without_reading_outside_bundle(tmp_path: Path) -> None:
    from pathlib import PurePosixPath

    from lacuna.security.limits import Limits
    from lacuna.security.paths import safe_join

    root = tmp_path / "bundle"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("synthetic canary", encoding="utf-8")
    link = root / "source.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this platform")
    with pytest.raises(BundleError, match="symlink"):
        safe_join(root, PurePosixPath("source.txt"), Limits())
