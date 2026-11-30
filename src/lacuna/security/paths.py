import re
import stat
from pathlib import Path, PurePosixPath

from lacuna.errors import BundleError
from lacuna.security.limits import Limits

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE = re.compile(r"^[A-Za-z]:")
_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def validate_source_path(rel: str) -> PurePosixPath:
    if not isinstance(rel, str) or not rel:
        raise BundleError("source path must be a non-empty string")
    if _CONTROL.search(rel):
        raise BundleError("source path contains a control character")
    if "\\" in rel or rel.startswith("/") or _DRIVE.match(rel):
        raise BundleError(f"source path must be POSIX-relative: {rel!r}")

    parts = rel.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise BundleError(f"source path contains an invalid component: {rel!r}")
    for part in parts:
        if ":" in part:
            raise BundleError(f"alternate data streams are not allowed: {rel!r}")
        if part.endswith((".", " ")):
            raise BundleError(f"source path component has a trailing dot or space: {rel!r}")
        device_name = part.split(".", maxsplit=1)[0].upper()
        if device_name in _RESERVED:
            raise BundleError(f"reserved Windows device name in source path: {rel!r}")
    return PurePosixPath(*parts)


def _is_reparse_point(path: Path) -> bool:
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attributes & _REPARSE_POINT)


def safe_join(root: Path, rel: PurePosixPath, limits: Limits) -> Path:
    del limits
    root_path = root.resolve(strict=True)
    if not root_path.is_dir():
        raise BundleError("bundle root is not a directory")
    candidate = root_path.joinpath(*rel.parts)

    current = root_path
    for part in rel.parts:
        current = current / part
        if current.is_symlink() or _is_reparse_point(current):
            raise BundleError(f"source path contains a symlink or reparse point: {rel}")

    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root_path)
    except ValueError as exc:
        raise BundleError(f"source path escapes the bundle root: {rel}") from exc
    if resolved != candidate:
        raise BundleError(f"source path resolves through an unexpected path: {rel}")
    return candidate


def check_casefold_collisions(paths: tuple[str, ...] | list[str]) -> None:
    seen: dict[str, str] = {}
    for path in paths:
        normalized = path.casefold()
        previous = seen.get(normalized)
        if previous is not None and previous != path:
            raise BundleError(f"case-insensitive source path collision: {previous!r} and {path!r}")
        if previous is not None:
            raise BundleError(f"duplicate source path: {path!r}")
        seen[normalized] = path
