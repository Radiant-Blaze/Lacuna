import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path("collector/LacunaCollect.ps1")


def test_collector_has_no_forbidden_operations_and_checks_reparse_points() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    for forbidden in (
        "Invoke-Expression",
        "Clear-EventLog",
        "Remove-EventLog",
        "wevtutil cl",
        "Set-Service",
        "Stop-Service",
        "Restart-Service",
        "reg add",
        "reg delete",
    ):
        assert forbidden.casefold() not in source.casefold(), forbidden
    assert "FileAttributes]::ReparsePoint" in source
    assert "$sourcesDir" in source


@pytest.mark.windows
def test_collector_refuses_sources_symlink(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("PowerShell collector test requires Windows")
    output = tmp_path / "output"
    output.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link = output / "sources"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        quoted_link = str(link).replace("'", "''")
        quoted_outside = str(outside).replace("'", "''")
        junction = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    "New-Item -ItemType Junction "
                    f"-Path '{quoted_link}' -Target '{quoted_outside}' | Out-Null"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if junction.returncode != 0:
            pytest.skip("neither directory symlinks nor junctions are permitted")
    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(SCRIPT.resolve()),
            "-OutputDir",
            str(output),
            "-StartTime",
            "2026-11-29T00:00:00Z",
            "-EndTime",
            "2026-11-30T00:00:00Z",
            "-Channels",
            "Application",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "reparse point" in (result.stderr + result.stdout).casefold()
    assert list(outside.iterdir()) == []
