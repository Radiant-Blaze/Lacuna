from pathlib import Path, PurePosixPath

import pytest

from lacuna.errors import BundleError
from lacuna.security.limits import Limits
from lacuna.security.paths import check_casefold_collisions, safe_join, validate_source_path


@pytest.mark.parametrize(
    "value",
    [
        "../outside",
        "/absolute",
        "C:/absolute",
        "C:relative",
        r"sources\file.xml",
        "sources/file.xml:stream",
        "sources/CON.txt",
        "sources/trailing.",
        "sources/trailing ",
        "sources//empty",
        "sources/./current",
    ],
)
def test_invalid_manifest_paths_are_rejected(value: str) -> None:
    with pytest.raises(BundleError):
        validate_source_path(value)


def test_casefold_collision_is_rejected() -> None:
    with pytest.raises(BundleError, match="collision"):
        check_casefold_collisions(["sources/A.xml", "sources/a.xml"])


def test_safe_join_rejects_symlink_outside_root(tmp_path: Path) -> None:
    root = tmp_path / "bundle"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("synthetic canary", encoding="utf-8")
    link = root / "link.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("the operating system does not permit creating symlinks")
    with pytest.raises(BundleError):
        safe_join(root, PurePosixPath("link.txt"), Limits())
    assert outside.read_text(encoding="utf-8") == "synthetic canary"
