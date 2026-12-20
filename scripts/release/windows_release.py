from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tomllib
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, cast

MANIFEST_NAME = "release-manifest.json"
CHECKSUMS_NAME = "SHA256SUMS.txt"
MANIFEST_SCHEMA = "lacuna.release/2"
LEGACY_MANIFEST_SCHEMA = "lacuna.release/1"
MAX_METADATA_BYTES = 4 * 1024 * 1024
MAX_RELEASE_BYTES = 2 * 1024**3
MAX_RELEASE_FILES = 100_000
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_VERSION = re.compile(r"[0-9A-Za-z.+-]{1,64}\Z")
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}


class ReleaseError(ValueError):
    pass


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ReleaseError(f"invalid JSON constant: {value}")


def _validate_relative_path(value: object) -> str:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise ReleaseError(f"invalid release path: {value!r}")
    if value.startswith("/") or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ReleaseError(f"invalid release path: {value!r}")
    parts = value.split("/")
    if any(part in {"", ".", ".."} or part.endswith((".", " ")) for part in parts):
        raise ReleaseError(f"invalid release path: {value!r}")
    if any(
        any(char in part for char in '<>:"|?*')
        or part.split(".", maxsplit=1)[0].upper() in _RESERVED_NAMES
        for part in parts
    ):
        raise ReleaseError(f"invalid release path: {value!r}")
    return PurePosixPath(*parts).as_posix()


def _is_reparse_point(status: os.stat_result) -> bool:
    return stat.S_ISLNK(status.st_mode) or bool(
        getattr(status, "st_file_attributes", 0) & _REPARSE_POINT
    )


def _release_root(directory: Path) -> Path:
    if not directory.exists() or not directory.is_dir():
        raise ReleaseError(f"release directory does not exist: {directory}")
    status = directory.lstat()
    if _is_reparse_point(status):
        raise ReleaseError("release directory must not be a symlink or reparse point")
    return directory.resolve(strict=True)


def _scan_files(root: Path) -> list[str]:
    results: list[str] = []
    seen: set[str] = set()
    stack: list[tuple[Path, str]] = [(root, "")]
    while stack:
        directory, prefix = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name.casefold())
        except OSError as exc:
            raise ReleaseError(f"cannot list release directory: {exc}") from exc
        for entry in entries:
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            relative = _validate_relative_path(relative)
            try:
                status = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise ReleaseError(f"cannot inspect release path {relative!r}: {exc}") from exc
            if _is_reparse_point(status):
                raise ReleaseError(f"release contains a symlink or reparse point: {relative}")
            if stat.S_ISDIR(status.st_mode):
                stack.append((Path(entry.path), relative))
            elif stat.S_ISREG(status.st_mode):
                folded = relative.casefold()
                if folded in seen:
                    raise ReleaseError(f"case-insensitive path collision: {relative}")
                seen.add(folded)
                results.append(relative)
                if len(results) > MAX_RELEASE_FILES:
                    raise ReleaseError("release contains too many files")
            else:
                raise ReleaseError(f"unsupported release entry: {relative}")
    return sorted(results)


def _hash_file(path: Path, *, byte_limit: int | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        if byte_limit is not None and path.stat().st_size > byte_limit:
            raise ReleaseError(f"release file exceeds its byte limit: {path.name}")
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                if byte_limit is not None and size > byte_limit:
                    raise ReleaseError(f"release file exceeds its byte limit: {path.name}")
                digest.update(chunk)
    except ReleaseError:
        raise
    except OSError as exc:
        raise ReleaseError(f"cannot read release file {path.name!r}: {exc}") from exc
    return digest.hexdigest(), size


def _project_info() -> tuple[Path, str]:
    project_root = Path(__file__).resolve().parents[2]
    try:
        project = tomllib.loads((project_root / "pyproject.toml").read_text(encoding="utf-8"))
        version = project["project"]["version"]
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
        raise ReleaseError(f"cannot read project version: {exc}") from exc
    if version != "1.0.0":
        raise ReleaseError(f"expected project version 1.0.0, found {version!r}")
    return project_root, version


def _git_text(project_root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=project_root,
        check=True,
        capture_output=True,
    )
    return os.fsdecode(result.stdout).rstrip("\r\n")


def _dirty_source_files(project_root: Path) -> list[dict[str, str | None]]:
    tracked = _git_text(
        project_root,
        "diff",
        "--name-only",
        "-z",
        "--no-renames",
        "HEAD",
        "--",
    )
    untracked = _git_text(
        project_root,
        "ls-files",
        "--others",
        "--exclude-standard",
        "-z",
    )
    paths = {item for item in (*tracked.split("\0"), *untracked.split("\0")) if item}
    records: list[dict[str, str | None]] = []
    for relative in sorted(paths, key=str.casefold):
        normalized = _validate_relative_path(relative.replace(os.sep, "/"))
        path = project_root.joinpath(*PurePosixPath(normalized).parts)
        try:
            status = path.lstat()
        except FileNotFoundError:
            records.append({"path": normalized, "state": "deleted", "sha256": None})
            continue
        if stat.S_ISLNK(status.st_mode):
            target = os.fsencode(os.readlink(path))
            digest = hashlib.sha256(b"symlink\0" + target).hexdigest()
            state = "symlink"
        elif stat.S_ISREG(status.st_mode):
            digest, _ = _hash_file(path)
            state = "file"
        else:
            raise ReleaseError(f"unsupported dirty source entry: {normalized}")
        records.append({"path": normalized, "state": state, "sha256": digest})
    return records


def _git_metadata(project_root: Path) -> tuple[str, bool, list[dict[str, str | None]], str]:
    try:
        revision = _git_text(project_root, "rev-parse", "--verify", "HEAD^{commit}")
        if not re.fullmatch(r"[0-9a-fA-F]{40,64}", revision):
            raise ReleaseError("Git returned an invalid source commit")
        commit_epoch = int(_git_text(project_root, "show", "-s", "--format=%ct", "HEAD"))
        source_changes = _dirty_source_files(project_root)
        timestamp_epoch = int(os.environ.get("SOURCE_DATE_EPOCH", commit_epoch))
        build_timestamp = (
            datetime.fromtimestamp(timestamp_epoch, UTC).isoformat().replace("+00:00", "Z")
        )
    except (OSError, ValueError, subprocess.CalledProcessError, OverflowError):
        return "unknown", True, [], "unknown"
    return revision, bool(source_changes), source_changes, build_timestamp


def _build_inputs(project_root: Path) -> list[dict[str, str]]:
    tracked_inputs = _git_text(
        project_root,
        "ls-files",
        "-z",
        "--",
        "Lacuna",
        "src/lacuna",
        "collector",
        "packaging/windows",
    )
    paths = {
        *tracked_inputs.split("\0"),
        "project/docs/user/windows-portable.md",
        "pyproject.toml",
        "scripts/release/Verify-LacunaRelease.ps1",
        "scripts/release/build_windows.ps1",
        "scripts/release/windows_release.py",
        "uv.lock",
    }
    paths.discard("")
    result = []
    for relative in sorted(paths, key=str.casefold):
        digest, _ = _hash_file(project_root / relative)
        result.append({"path": relative, "sha256": digest})
    return result


def _dependency_inventory() -> list[dict[str, str]]:
    inventory = []
    for distribution in importlib.metadata.distributions():
        try:
            name = distribution.metadata["Name"]
        except KeyError:
            continue
        if name and distribution.version:
            inventory.append({"name": name, "version": distribution.version})
    return sorted(inventory, key=lambda item: (item["name"].casefold(), item["version"]))


def _build_environment(
    project_root: Path, pyinstaller_version: str, build_command: str
) -> dict[str, object]:
    if not _VERSION.fullmatch(pyinstaller_version):
        raise ReleaseError("invalid PyInstaller version")
    if not build_command or len(build_command) > 1024:
        raise ReleaseError("invalid build command metadata")
    lock_hash, _ = _hash_file(project_root / "uv.lock")
    revision, dirty, changes, build_timestamp = _git_metadata(project_root)
    embedded_resources = []
    for source, destination in (
        ("collector/LacunaCollect.ps1", "lacuna/collector/LacunaCollect.ps1"),
        ("src/lacuna/catalog/expectations.yaml", "lacuna/catalog/expectations.yaml"),
        ("src/lacuna/report/templates/report.html.j2", "lacuna/report/templates/report.html.j2"),
    ):
        digest, _ = _hash_file(project_root / source)
        embedded_resources.append({"source": source, "destination": destination, "sha256": digest})
    return {
        "python_version": platform.python_version(),
        "pyinstaller_version": pyinstaller_version,
        "operating_system": platform.system(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "uv_lock_sha256": lock_hash,
        "source_revision": revision,
        "source_tree_dirty": dirty,
        "source_changes": changes,
        "build_timestamp_utc": build_timestamp,
        "build_command": build_command,
        "dependency_inventory": _dependency_inventory(),
        "build_inputs": _build_inputs(project_root),
        "embedded_resources": embedded_resources,
    }


def _write_new(path: Path, content: bytes) -> None:
    try:
        with path.open("xb") as stream:
            stream.write(content)
    except FileExistsError as exc:
        raise ReleaseError(f"refusing to overwrite {path.name}") from exc
    except OSError as exc:
        raise ReleaseError(f"cannot write {path.name}: {exc}") from exc


def create_release_manifest(
    release_dir: Path, pyinstaller_version: str, build_command: str | None = None
) -> dict[str, Any]:
    root = _release_root(release_dir)
    paths = _scan_files(root)
    if MANIFEST_NAME in paths or CHECKSUMS_NAME in paths:
        raise ReleaseError("release metadata files already exist")
    project_root, version = _project_info()
    file_entries = []
    total_size = 0
    for relative in paths:
        path = root.joinpath(*PurePosixPath(relative).parts)
        digest, size = _hash_file(path, byte_limit=MAX_RELEASE_BYTES - total_size)
        total_size += size
        file_entries.append({"path": relative, "size": size, "sha256": digest})
    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "product": "Lacuna",
        "version": version,
        "target": "windows-x64",
        "build_environment": _build_environment(
            project_root,
            pyinstaller_version,
            build_command or "python scripts/release/windows_release.py create",
        ),
        "files": file_entries,
    }
    manifest_bytes = (
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    ).encode("utf-8")
    _write_new(root / MANIFEST_NAME, manifest_bytes)

    checksum_rows = [f"{entry['sha256']}  {entry['path']}" for entry in file_entries]
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    checksum_rows.append(f"{manifest_hash}  {MANIFEST_NAME}")
    _write_new(root / CHECKSUMS_NAME, ("\n".join(checksum_rows) + "\n").encode("utf-8"))
    verify_release(release_dir)
    return manifest


def _read_metadata_file(path: Path) -> bytes:
    try:
        size = path.stat().st_size
        if size > MAX_METADATA_BYTES:
            raise ReleaseError(f"{path.name} exceeds the 4 MiB limit")
        return path.read_bytes()
    except OSError as exc:
        raise ReleaseError(f"cannot read {path.name}: {exc}") from exc


def _parse_manifest(root: Path) -> dict[str, Any]:
    raw = _read_metadata_file(root / MANIFEST_NAME)
    try:
        document = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"invalid release manifest JSON: {exc}") from exc
    if not isinstance(document, dict) or set(document) != {
        "schema",
        "product",
        "version",
        "target",
        "build_environment",
        "files",
    }:
        raise ReleaseError("invalid release manifest fields")
    if (
        document["schema"] not in (LEGACY_MANIFEST_SCHEMA, MANIFEST_SCHEMA)
        or document["product"] != "Lacuna"
        or document["version"] != "1.0.0"
        or document["target"] != "windows-x64"
    ):
        raise ReleaseError("unsupported release manifest identity")
    environment = document["build_environment"]
    legacy_environment_fields = {
        "python_version",
        "pyinstaller_version",
        "operating_system",
        "os_version",
        "architecture",
        "uv_lock_sha256",
        "source_revision",
        "source_tree_dirty",
    }
    current_environment_fields = legacy_environment_fields | {
        "source_changes",
        "build_timestamp_utc",
        "build_command",
        "dependency_inventory",
        "build_inputs",
        "embedded_resources",
    }
    if not isinstance(environment, dict) or set(environment) != (
        legacy_environment_fields
        if document["schema"] == LEGACY_MANIFEST_SCHEMA
        else current_environment_fields
    ):
        raise ReleaseError("invalid build environment metadata")
    for key in (
        "python_version",
        "pyinstaller_version",
        "operating_system",
        "os_version",
        "architecture",
    ):
        if not isinstance(environment[key], str) or not environment[key]:
            raise ReleaseError(f"invalid build environment value: {key}")
    if not isinstance(environment["source_tree_dirty"], bool) or not _SHA256.fullmatch(
        str(environment["uv_lock_sha256"])
    ):
        raise ReleaseError("invalid build environment integrity metadata")
    if not isinstance(document["files"], list) or not document["files"]:
        raise ReleaseError("release manifest must list files")
    if len(document["files"]) > MAX_RELEASE_FILES:
        raise ReleaseError("release manifest lists too many files")
    if document["schema"] == MANIFEST_SCHEMA:
        revision = environment["source_revision"]
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-fA-F]{40,64}", revision):
            raise ReleaseError("invalid source commit in build environment metadata")
        source_changes = environment["source_changes"]
        if not isinstance(source_changes, list):
            raise ReleaseError("invalid source change inventory")
        if bool(source_changes) != environment["source_tree_dirty"]:
            raise ReleaseError("source dirty flag does not match source change inventory")
        seen_changes: set[str] = set()
        for change in source_changes:
            if not isinstance(change, dict) or set(change) != {"path", "state", "sha256"}:
                raise ReleaseError("invalid source change record")
            path = _validate_relative_path(change["path"])
            if path.casefold() in seen_changes:
                raise ReleaseError("duplicate path in source change inventory")
            seen_changes.add(path.casefold())
            state = change["state"]
            digest = change["sha256"]
            if (
                state not in {"file", "symlink", "deleted"}
                or (state == "deleted" and digest is not None)
                or (
                    state != "deleted"
                    and (not isinstance(digest, str) or not _SHA256.fullmatch(digest))
                )
            ):
                raise ReleaseError("invalid source change record")
        if not isinstance(environment["build_timestamp_utc"], str):
            raise ReleaseError("invalid build timestamp")
        try:
            parsed_timestamp = datetime.fromisoformat(
                environment["build_timestamp_utc"].replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ReleaseError("invalid build timestamp") from exc
        if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
            raise ReleaseError("build timestamp must include a timezone")
        if not isinstance(environment["build_command"], str) or not environment["build_command"]:
            raise ReleaseError("invalid build command")
        dependencies = environment["dependency_inventory"]
        if not isinstance(dependencies, list):
            raise ReleaseError("invalid dependency inventory")
        for dependency in dependencies:
            if (
                not isinstance(dependency, dict)
                or set(dependency) != {"name", "version"}
                or not isinstance(dependency["name"], str)
                or not dependency["name"]
                or not isinstance(dependency["version"], str)
                or not dependency["version"]
            ):
                raise ReleaseError("invalid dependency inventory record")
        inputs = environment["build_inputs"]
        if not isinstance(inputs, list) or not inputs:
            raise ReleaseError("invalid build input inventory")
        for input_record in inputs:
            if (
                not isinstance(input_record, dict)
                or set(input_record) != {"path", "sha256"}
                or not isinstance(input_record["path"], str)
                or not _SHA256.fullmatch(str(input_record["sha256"]))
            ):
                raise ReleaseError("invalid build input record")
            _validate_relative_path(input_record["path"])
        resources = environment["embedded_resources"]
        if not isinstance(resources, list):
            raise ReleaseError("invalid embedded resource inventory")
        for resource in resources:
            if (
                not isinstance(resource, dict)
                or set(resource) != {"source", "destination", "sha256"}
                or not isinstance(resource["source"], str)
                or not isinstance(resource["destination"], str)
                or not _SHA256.fullmatch(str(resource["sha256"]))
            ):
                raise ReleaseError("invalid embedded resource record")
            _validate_relative_path(resource["source"])
            _validate_relative_path(resource["destination"])
    return document


def _parse_checksums(raw: bytes) -> dict[str, str]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReleaseError("checksum file is not UTF-8") from exc
    result: dict[str, str] = {}
    folded: set[str] = set()
    for line in text.splitlines():
        if len(line) < 67 or line[64:66] != "  ":
            raise ReleaseError("invalid checksum line")
        digest = line[:64]
        relative = _validate_relative_path(line[66:])
        if not _SHA256.fullmatch(digest):
            raise ReleaseError("invalid SHA-256 digest in checksum file")
        if relative.casefold() in folded:
            raise ReleaseError(f"duplicate checksum path: {relative}")
        folded.add(relative.casefold())
        result[relative] = digest
    if not result:
        raise ReleaseError("checksum file is empty")
    return result


def verify_release(release_dir: Path) -> dict[str, Any]:
    root = _release_root(release_dir)
    actual_paths = _scan_files(root)
    manifest = _parse_manifest(root)
    expected: dict[str, dict[str, object]] = {}
    folded: set[str] = set()
    total_size = 0
    for entry in manifest["files"]:
        if not isinstance(entry, dict) or set(entry) != {"path", "size", "sha256"}:
            raise ReleaseError("invalid file record in release manifest")
        relative = _validate_relative_path(entry["path"])
        if relative.casefold() in folded:
            raise ReleaseError(f"duplicate or case-colliding manifest path: {relative}")
        folded.add(relative.casefold())
        size = entry["size"]
        digest = entry["sha256"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ReleaseError(f"invalid size for release file: {relative}")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ReleaseError(f"invalid SHA-256 for release file: {relative}")
        total_size += size
        if total_size > MAX_RELEASE_BYTES:
            raise ReleaseError("release exceeds the 2 GiB size limit")
        expected[relative] = {"size": size, "sha256": digest}

    metadata_paths = {MANIFEST_NAME, CHECKSUMS_NAME}
    for metadata_path in metadata_paths:
        if metadata_path.casefold() in folded:
            raise ReleaseError(f"manifest must not list {metadata_path}")
    expected_actual = set(expected) | metadata_paths
    if {path.casefold() for path in actual_paths} != {path.casefold() for path in expected_actual}:
        missing = sorted(expected_actual - set(actual_paths))
        unexpected = sorted(set(actual_paths) - expected_actual)
        raise ReleaseError(
            f"release file inventory mismatch; missing={missing}, unexpected={unexpected}"
        )

    checksums = _parse_checksums(_read_metadata_file(root / CHECKSUMS_NAME))
    expected_checksums = {path: str(entry["sha256"]) for path, entry in expected.items()}
    manifest_hash, _ = _hash_file(root / MANIFEST_NAME)
    expected_checksums[MANIFEST_NAME] = manifest_hash
    if {path.casefold(): digest for path, digest in checksums.items()} != {
        path.casefold(): digest for path, digest in expected_checksums.items()
    }:
        raise ReleaseError("checksum inventory does not match the release manifest")

    for relative, entry in expected.items():
        path = root.joinpath(*PurePosixPath(relative).parts)
        expected_size = cast(int, entry["size"])
        actual_hash, actual_size = _hash_file(path, byte_limit=expected_size)
        if actual_size != entry["size"] or actual_hash != entry["sha256"]:
            raise ReleaseError(f"release file integrity mismatch: {relative}")
    return manifest


def create_archive(release_dir: Path, output_path: Path) -> Path:
    verify_release(release_dir)
    root = _release_root(release_dir)
    if root.name != "Lacuna":
        raise ReleaseError("portable application directory must be named Lacuna")
    output = output_path.resolve()
    if output.is_relative_to(root):
        raise ReleaseError("archive must be outside the portable application directory")
    if output.exists() or output.with_suffix(output.suffix + ".sha256").exists():
        raise ReleaseError("refusing to overwrite an existing archive or checksum")
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(
            output,
            mode="x",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
        ) as archive:
            for relative in _scan_files(root):
                info = zipfile.ZipInfo(f"Lacuna/{relative}", date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                path = root.joinpath(*PurePosixPath(relative).parts)
                with path.open("rb") as source, archive.open(info, "w") as target:
                    shutil.copyfileobj(source, target, length=1024 * 1024)
    except (OSError, zipfile.BadZipFile) as exc:
        raise ReleaseError(f"cannot create distribution archive: {exc}") from exc
    archive_hash, _ = _hash_file(output)
    sidecar = output.with_suffix(output.suffix + ".sha256")
    _write_new(sidecar, f"{archive_hash}  {output.name}\n".encode())
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create or verify Lacuna Windows release artifacts."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("--release-dir", type=Path, required=True)
    create.add_argument("--pyinstaller-version", required=True)
    create.add_argument(
        "--build-command",
        default="python scripts/release/windows_release.py create",
    )
    verify = commands.add_parser("verify")
    verify.add_argument("--release-dir", type=Path, required=True)
    archive = commands.add_parser("archive")
    archive.add_argument("--release-dir", type=Path, required=True)
    archive.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            manifest = create_release_manifest(
                args.release_dir,
                args.pyinstaller_version,
                build_command=args.build_command,
            )
            print(f"Release manifest created: {len(manifest['files'])} files")
        elif args.command == "verify":
            manifest = verify_release(args.release_dir)
            print(
                f"Release verified: {len(manifest['files'])} files; "
                f"Lacuna {manifest['version']}; {manifest['target']}"
            )
        else:
            path = create_archive(args.release_dir, args.output)
            print(f"Archive created: {path.name}")
        return 0
    except (OSError, ReleaseError) as exc:
        print(f"release error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
