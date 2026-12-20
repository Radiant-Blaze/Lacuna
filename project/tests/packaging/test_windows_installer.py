from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from windows_release import create_release_manifest

ROOT = Path(__file__).resolve().parents[3]
PACKAGING = ROOT / "packaging" / "windows"
POWERSHELL = shutil.which("powershell.exe")


def _run_powershell(script: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    assert POWERSHELL is not None
    return subprocess.run(
        [
            POWERSHELL,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            *arguments,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _make_release(root: Path) -> None:
    root.mkdir()
    for name, content in {
        "Lacuna.exe": b"synthetic executable placeholder",
        "lacuna.cmd": b'@echo off\r\n"%~dp0Lacuna.exe" %*\r\nexit /b %errorlevel%\r\n',
        "README.md": b"synthetic release instructions\n",
        "LICENSE": b"synthetic license\n",
        "Verify-LacunaRelease.ps1": (
            ROOT / "scripts" / "release" / "Verify-LacunaRelease.ps1"
        ).read_bytes(),
        "install.ps1": (PACKAGING / "install.ps1").read_bytes(),
        "uninstall.ps1": (PACKAGING / "uninstall.ps1").read_bytes(),
        "_internal/runtime.dat": b"synthetic runtime payload",
    }.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    create_release_manifest(root, "6.22.3")


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell installer")
def test_user_install_and_uninstall_preserve_paths_with_spaces(tmp_path: Path) -> None:
    release = tmp_path / "portable release with spaces"
    _make_release(release)
    install_directory = tmp_path / "installed app with spaces" / "Lacuna"

    installed = _run_powershell(
        release / "install.ps1",
        "-InstallDirectory",
        str(install_directory),
        "-SkipPathUpdate",
    )
    assert installed.returncode == 0, installed.stdout + installed.stderr
    assert (install_directory / "Lacuna.exe").is_file()
    assert (install_directory / "_internal" / "runtime.dat").is_file()

    removed = _run_powershell(
        install_directory / "uninstall.ps1",
        "-InstallDirectory",
        str(install_directory),
        "-SkipPathUpdate",
    )
    assert removed.returncode == 0, removed.stdout + removed.stderr
    assert not install_directory.exists()


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell installer")
def test_user_install_refuses_existing_unrelated_target(tmp_path: Path) -> None:
    release = tmp_path / "portable release"
    _make_release(release)
    install_directory = tmp_path / "existing app" / "Lacuna"
    install_directory.mkdir(parents=True)
    sentinel = install_directory / "keep.txt"
    sentinel.write_text("unrelated user file", encoding="utf-8")

    result = _run_powershell(
        release / "install.ps1",
        "-InstallDirectory",
        str(install_directory),
        "-SkipPathUpdate",
    )
    assert result.returncode != 0
    assert sentinel.read_text(encoding="utf-8") == "unrelated user file"


def test_installer_requires_integrity_metadata() -> None:
    source = (PACKAGING / "install.ps1").read_text(encoding="utf-8")
    assert "release-manifest.json" in source
    assert "SHA256SUMS.txt" in source
    assert "refusing to overwrite" in source
