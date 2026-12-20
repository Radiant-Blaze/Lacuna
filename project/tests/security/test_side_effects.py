import shutil
import socket
import subprocess
import urllib.request
from pathlib import Path

from Lacuna.cli import main


def test_analysis_does_not_use_network_or_spawn_processes(monkeypatch, tmp_path: Path) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected external side effect")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr("os.system", forbidden)
    result = main(
        [
            "analyze",
            "project/tests/fixtures/bundles/clear_security",
            "-o",
            str(tmp_path / "reports"),
            "--format",
            "json",
            "--now",
            "2026-11-30T12:00:00Z",
        ]
    )
    assert result == 0


def test_unlisted_source_is_not_parsed(tmp_path: Path) -> None:
    fixture = tmp_path / "bundle"
    shutil.copytree(Path("project/tests/fixtures/bundles/clean_minimal"), fixture)
    output = tmp_path / "reports"
    # The analyzer consumes only paths named by manifest.json; the unlisted
    # hostile file must not affect the verified bundle or its report.
    extra = fixture / "sources" / "unlisted-hostile.xml"
    extra.write_text("<!DOCTYPE x [<!ENTITY leak 'CANARY'>]><Events>&leak;</Events>")
    assert (
        main(
            [
                "analyze",
                str(fixture),
                "-o",
                str(output),
                "--format",
                "json",
                "--now",
                "2026-11-30T12:00:00Z",
            ]
        )
        == 0
    )
    assert output.joinpath("report.json").is_file()
