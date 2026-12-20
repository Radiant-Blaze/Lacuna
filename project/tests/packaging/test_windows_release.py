import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from windows_release import (
    CHECKSUMS_NAME,
    MANIFEST_NAME,
    ReleaseError,
    _git_metadata,
    _parse_manifest,
    create_archive,
    create_release_manifest,
    verify_release,
)

ROOT = Path(__file__).resolve().parents[3]
VERIFY_SCRIPT = ROOT / "scripts" / "release" / "Verify-LacunaRelease.ps1"
BUILD_SCRIPT = ROOT / "scripts" / "release" / "build_windows.ps1"


def make_release(root: Path) -> Path:
    release = root / "Lacuna"
    release.mkdir(parents=True)
    (release / "Lacuna.exe").write_bytes(b"synthetic executable bytes")
    (release / "README.md").write_text("Synthetic release.\n", encoding="utf-8")
    (release / "Verify-LacunaRelease.ps1").write_bytes(VERIFY_SCRIPT.read_bytes())
    create_release_manifest(release, "6.22.3", "pytest synthetic build")
    return release


def test_git_metadata_records_clean_source_and_dirty_file_hashes(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()

    def git(*arguments: str) -> str:
        result = subprocess.run(
            ["git", *arguments],
            cwd=repository,
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()

    git("init", "--quiet")
    git("config", "user.name", "Lacuna Tests")
    git("config", "user.email", "tests@example.invalid")
    (repository / "tracked.txt").write_text("baseline\n", encoding="utf-8")
    (repository / "removed.txt").write_text("baseline\n", encoding="utf-8")
    git("add", "tracked.txt", "removed.txt")
    git("commit", "--quiet", "-m", "baseline")

    revision, dirty, changes, timestamp = _git_metadata(repository)
    assert revision == git("rev-parse", "HEAD")
    assert dirty is False
    assert changes == []
    assert timestamp.endswith("Z")

    (repository / "tracked.txt").write_text("modified\n", encoding="utf-8")
    (repository / "removed.txt").unlink()
    (repository / "untracked.txt").write_text("new\n", encoding="utf-8")
    revision, dirty, changes, _timestamp = _git_metadata(repository)
    records = {record["path"]: record for record in changes}
    assert revision == git("rev-parse", "HEAD")
    assert dirty is True
    assert records["tracked.txt"]["state"] == "file"
    assert (
        records["tracked.txt"]["sha256"]
        == hashlib.sha256((repository / "tracked.txt").read_bytes()).hexdigest()
    )
    assert records["removed.txt"] == {
        "path": "removed.txt",
        "state": "deleted",
        "sha256": None,
    }
    assert records["untracked.txt"]["state"] == "file"
    assert (
        records["untracked.txt"]["sha256"]
        == hashlib.sha256((repository / "untracked.txt").read_bytes()).hexdigest()
    )


def test_release_manifest_detects_tampering_and_unexpected_files(tmp_path: Path) -> None:
    release = make_release(tmp_path)
    manifest = verify_release(release)
    assert manifest["version"] == "1.0.0"
    assert len(manifest["files"]) == 3
    assert manifest["schema"] == "lacuna.release/2"
    environment = manifest["build_environment"]
    assert environment["build_command"] == "pytest synthetic build"
    assert len(environment["source_revision"]) == 40
    assert isinstance(environment["source_tree_dirty"], bool)
    assert bool(environment["source_changes"]) is environment["source_tree_dirty"]
    assert environment["dependency_inventory"]
    assert environment["build_inputs"]
    assert len(environment["embedded_resources"]) == 3

    (release / "Lacuna.exe").write_bytes(b"changed")
    with pytest.raises(ReleaseError, match="integrity mismatch"):
        verify_release(release)

    (release / "Lacuna.exe").write_bytes(b"synthetic executable bytes")
    (release / "unexpected.txt").write_text("unexpected\n", encoding="utf-8")
    with pytest.raises(ReleaseError, match="inventory mismatch"):
        verify_release(release)


def test_release_manifest_rejects_dirty_flag_without_change_inventory(tmp_path: Path) -> None:
    release = make_release(tmp_path)
    manifest_path = release / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["build_environment"]["source_tree_dirty"] = not bool(
        manifest["build_environment"]["source_changes"]
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ReleaseError, match="dirty flag does not match"):
        _parse_manifest(release)


def test_python_verifier_accepts_committed_legacy_release() -> None:
    manifest = verify_release(ROOT / "release" / "Lacuna")
    assert manifest["schema"] == "lacuna.release/1"
    assert manifest["build_environment"]["source_tree_dirty"] is True


def test_release_manifest_rejects_traversal_even_with_matching_checksum(tmp_path: Path) -> None:
    release = make_release(tmp_path)
    manifest_path = release / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"][0]["path"] = "../outside"
    raw = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    manifest_path.write_bytes(raw)
    checksum_lines = (release / CHECKSUMS_NAME).read_text(encoding="utf-8").splitlines()
    checksum_lines[-1] = f"{hashlib.sha256(raw).hexdigest()}  {MANIFEST_NAME}"
    (release / CHECKSUMS_NAME).write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    with pytest.raises(ReleaseError, match="invalid release path"):
        verify_release(release)


def test_release_verifier_bounds_file_hashing_to_manifest_size(tmp_path: Path) -> None:
    release = make_release(tmp_path)
    manifest_path = release / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    executable = next(record for record in manifest["files"] if record["path"] == "Lacuna.exe")
    executable["size"] = 1
    raw = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    manifest_path.write_bytes(raw)
    checksum_lines = (release / CHECKSUMS_NAME).read_text(encoding="utf-8").splitlines()
    checksum_lines[-1] = f"{hashlib.sha256(raw).hexdigest()}  {MANIFEST_NAME}"
    (release / CHECKSUMS_NAME).write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    with pytest.raises(ReleaseError, match="exceeds its byte limit"):
        verify_release(release)


def test_manifest_creation_bounds_hashing_to_remaining_release_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = tmp_path / "Lacuna"
    release.mkdir()
    (release / "payload.bin").write_bytes(b"x" * 32)
    monkeypatch.setattr("windows_release.MAX_RELEASE_BYTES", 8)

    with pytest.raises(ReleaseError, match="exceeds its byte limit"):
        create_release_manifest(release, "6.22.3")
    assert not (release / MANIFEST_NAME).exists()


def test_release_manifest_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    release = make_release(tmp_path)
    manifest_path = release / MANIFEST_NAME
    manifest_path.write_text('{"schema":"lacuna.release/1","schema":"other"}\n', encoding="utf-8")

    with pytest.raises(ReleaseError, match="duplicate JSON key"):
        verify_release(release)


def test_release_manifest_rejects_reparse_points(tmp_path: Path) -> None:
    release = make_release(tmp_path)
    target = tmp_path / "outside.txt"
    target.write_text("outside\n", encoding="utf-8")
    link = release / "outside-link"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlink creation is unavailable: {exc}")

    with pytest.raises(ReleaseError, match="symlink or reparse point"):
        verify_release(release)


def test_archive_is_deterministic_and_has_detached_checksum(tmp_path: Path) -> None:
    release = make_release(tmp_path)
    first = create_archive(release, tmp_path / "first.zip")
    first_bytes = first.read_bytes()
    second = create_archive(release, tmp_path / "second.zip")

    assert first_bytes == second.read_bytes()
    expected = hashlib.sha256(first_bytes).hexdigest()
    assert first.with_suffix(".zip.sha256").read_text(encoding="utf-8") == (
        f"{expected}  first.zip\n"
    )


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell release verifier")
def test_powershell_verifier_accepts_and_rejects_release(tmp_path: Path) -> None:
    powershell = shutil.which("powershell.exe")
    if powershell is None:
        pytest.skip("Windows PowerShell 5.1 is unavailable")
    release = make_release(tmp_path)
    result = subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(VERIFY_SCRIPT),
            "-ReleaseDirectory",
            str(release),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["Release integrity verified: 3 files; Lacuna 1.0.0."]

    (release / "extra.txt").write_text("unexpected\n", encoding="utf-8")
    rejected = subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(VERIFY_SCRIPT),
            "-ReleaseDirectory",
            str(release),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert rejected.returncode == 1
    assert "Unexpected or missing release files" in rejected.stderr


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell build script")
def test_build_script_rejects_output_outside_dist(tmp_path: Path) -> None:
    powershell = shutil.which("powershell.exe")
    if powershell is None:
        pytest.skip("Windows PowerShell 5.1 is unavailable")
    outside = tmp_path / "outside-release"
    result = subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(BUILD_SCRIPT),
            "-OutputRoot",
            str(outside),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "OutputRoot must be a new directory below the repository dist directory" in (
        result.stderr + result.stdout
    )
    assert not outside.exists()
