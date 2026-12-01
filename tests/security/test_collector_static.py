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
        pytest.skip("directory symlink creation is unavailable")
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
    assert result.returncode == 2
    assert "sources directory that is a reparse point" in result.stderr
    assert list(outside.iterdir()) == []
