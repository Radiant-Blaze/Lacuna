from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from check_sandbox_output import inspect_bootstrap_result, inspect_guest_evidence

ROOT = Path(__file__).resolve().parents[3]
BOOTSTRAPPER = ROOT / "scripts" / "release" / "run_sandbox_guest_bootstrap.ps1"
POWERSHELL = shutil.which("powershell.exe")


def _bootstrap_result(
    evidence_dir: Path,
    *,
    status: str = "passed",
    completed: bool = True,
    bootstrapper_exit_code: int = 0,
    harness_exit_code: int | None = 0,
    exception: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "status": status,
        "completed": completed,
        "started_at": "2026-12-08T10:00:00.0000000Z",
        "completed_at": "2026-12-08T10:00:10.0000000Z",
        "stage": "harness_completed",
        "powershell_version": "5.1.26100.9818",
        "powershell_executable": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "powershell_edition": "Desktop",
        "guest_identity": r"WDAGUtilityAccount",
        "operating_system": {
            "product_name": "Windows 11 Pro",
            "build": "26300",
            "version": "Microsoft Windows NT 10.0.26300.0",
        },
        "harness_path": r"C:\Lacuna\repo\scripts\release\run_sandbox_analyzer_tests.ps1",
        "working_directory": r"C:\Lacuna\repo",
        "output_directory": r"C:\Lacuna\out",
        "python_path": r"C:\Lacuna\python\python.exe",
        "harness_exit_code": harness_exit_code,
        "bootstrapper_exit_code": bootstrapper_exit_code,
        "stdout_path": str(evidence_dir / "harness.stdout.txt"),
        "stderr_path": str(evidence_dir / "harness.stderr.txt"),
        "exception": exception,
    }


def _write_successful_guest_evidence(output_dir: Path, evidence_dir: Path) -> None:
    output_dir.mkdir(parents=True)
    evidence_dir.mkdir(parents=True)
    (output_dir / "pytest.txt").write_text("51 passed in 1.23s\n", encoding="utf-8")
    (output_dir / "status.txt").write_text("EXIT_CODE=0\n", encoding="ascii")
    (output_dir / "checker-status.txt").write_text("CHECKER_EXIT_CODE=0\n", encoding="ascii")
    (output_dir / "check.json").write_text(
        json.dumps(
            {
                "state": "passed",
                "exit_code": 0,
                "pytest_summary": "51 passed in 1.23s",
            }
        ),
        encoding="utf-8",
    )
    (evidence_dir / "bootstrap.log").write_text(
        "\n".join(
            (
                "bootstrap_started utc=2026-12-08T10:00:00Z",
                "runtime_validated powershell_version=5.1.26100.9818",
                "harness_resolved path=C:\\Lacuna\\run.ps1 working_directory=C:\\Lacuna",
                "harness_process_starting",
                "harness_process_completed exit_code=0",
                "bootstrap_completed status=passed exit_code=0",
            )
        ),
        encoding="utf-8",
    )
    (evidence_dir / "harness.stdout.txt").write_text("synthetic stdout\n", encoding="utf-8")
    (evidence_dir / "harness.stderr.txt").write_text("", encoding="utf-8")
    (evidence_dir / "bootstrap-result.json").write_text(
        json.dumps(_bootstrap_result(evidence_dir)),
        encoding="utf-8",
    )


def _write_harness(path: Path, body: str) -> None:
    path.write_text(
        "param([string]$OutputDirectory, [string]$PythonPath)\n" + body + "\n",
        encoding="utf-8",
    )


def _require_powershell() -> str:
    if POWERSHELL is None:
        pytest.skip("Windows PowerShell 5.1 is unavailable")
    return POWERSHELL


def _run_bootstrapper(
    tmp_path: Path,
    harness_path: Path,
    *,
    powershell_path: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    powershell = _require_powershell()
    output_dir = tmp_path / "harness output"
    evidence_dir = tmp_path / "bootstrap evidence"
    arguments = [
        powershell,
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(BOOTSTRAPPER),
        "-HarnessPath",
        str(harness_path),
        "-OutputDirectory",
        str(output_dir),
        "-EvidenceDirectory",
        str(evidence_dir),
        "-PythonPath",
        sys.executable,
        "-WorkingDirectory",
        str(tmp_path),
    ]
    if powershell_path is not None:
        arguments.extend(("-PowerShellExecutablePath", str(powershell_path)))
    return subprocess.run(arguments, capture_output=True, text=True, check=False, timeout=30)


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5.1 bootstrapper")
def test_bootstrapper_records_missing_harness(tmp_path: Path) -> None:
    result = _run_bootstrapper(tmp_path, tmp_path / "missing.ps1")
    evidence = tmp_path / "bootstrap evidence"
    status = json.loads((evidence / "bootstrap-result.json").read_text(encoding="utf-8"))

    assert result.returncode == 10
    assert status["status"] == "bootstrap_failed"
    assert status["exception"]["stage"] == "validate_harness"
    assert status["exception"]["script_path"].endswith("missing.ps1")
    assert "missing or is not a file" in status["exception"]["message"]
    assert (evidence / "bootstrap.log").is_file()


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5.1 bootstrapper")
def test_bootstrapper_rejects_directory_as_harness_path(tmp_path: Path) -> None:
    harness_directory = tmp_path / "not a script"
    harness_directory.mkdir()
    result = _run_bootstrapper(tmp_path, harness_directory)
    status = json.loads(
        (tmp_path / "bootstrap evidence" / "bootstrap-result.json").read_text(encoding="utf-8")
    )

    assert result.returncode == 10
    assert status["status"] == "bootstrap_failed"
    assert status["exception"]["stage"] == "validate_harness"


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5.1 bootstrapper")
def test_bootstrapper_records_child_process_start_failure(tmp_path: Path) -> None:
    harness = tmp_path / "valid.ps1"
    _write_harness(harness, "exit 0")
    invalid_powershell = tmp_path / "powershell.exe"
    invalid_powershell.write_text("not an executable", encoding="ascii")

    result = _run_bootstrapper(tmp_path, harness, powershell_path=invalid_powershell)
    status = json.loads(
        (tmp_path / "bootstrap evidence" / "bootstrap-result.json").read_text(encoding="utf-8")
    )

    assert result.returncode == 10
    assert status["status"] == "bootstrap_failed"
    assert status["exception"]["stage"] == "launch_harness"
    assert status["exception"]["script_path"] == str(harness)


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5.1 bootstrapper")
def test_bootstrapper_preserves_harness_nonzero_exit_code(tmp_path: Path) -> None:
    harness = tmp_path / "exit-23.ps1"
    _write_harness(harness, "Write-Output 'synthetic harness output'; exit 23")

    result = _run_bootstrapper(tmp_path, harness)
    evidence = tmp_path / "bootstrap evidence"
    status = json.loads((evidence / "bootstrap-result.json").read_text(encoding="utf-8"))

    assert result.returncode == 23
    assert status["status"] == "harness_failed"
    assert status["harness_exit_code"] == 23
    assert status["bootstrapper_exit_code"] == 23
    assert "synthetic harness output" in (evidence / "harness.stdout.txt").read_text(
        encoding="utf-8"
    )


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5.1 bootstrapper")
def test_bootstrapper_captures_harness_exception_and_stderr(tmp_path: Path) -> None:
    harness = tmp_path / "throw.ps1"
    _write_harness(harness, "throw 'synthetic harness exception'")

    result = _run_bootstrapper(tmp_path, harness)
    evidence = tmp_path / "bootstrap evidence"
    status = json.loads((evidence / "bootstrap-result.json").read_text(encoding="utf-8"))

    assert result.returncode != 0
    assert status["status"] == "harness_failed"
    assert status["exception"]["kind"] == "harness_process_failure"
    assert "synthetic harness exception" in status["exception"]["stack_trace"]
    assert status["exception"]["script_path"] == str(harness)


@pytest.mark.windows
@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5.1 bootstrapper")
def test_bootstrapper_runs_successfully_and_records_guest_environment(tmp_path: Path) -> None:
    harness = tmp_path / "success.ps1"
    _write_harness(
        harness,
        "[Console]::Error.WriteLine('synthetic stderr'); Write-Output 'synthetic stdout'; exit 0",
    )

    result = _run_bootstrapper(tmp_path, harness)
    evidence = tmp_path / "bootstrap evidence"
    status = json.loads((evidence / "bootstrap-result.json").read_text(encoding="utf-8"))

    assert result.returncode == 0
    assert status["status"] == "passed"
    assert status["completed"] is True
    assert status["powershell_version"].startswith("5.1")
    assert status["powershell_edition"] == "Desktop"
    assert status["guest_identity"]
    assert status["operating_system"]["build"]
    assert Path(status["harness_path"]) == harness.resolve()
    assert "synthetic stdout" in (evidence / "harness.stdout.txt").read_text(encoding="utf-8")
    assert "synthetic stderr" in (evidence / "harness.stderr.txt").read_text(encoding="utf-8")


def test_bootstrap_result_rejects_missing_malformed_and_incomplete_files(
    tmp_path: Path,
) -> None:
    result_path = tmp_path / "bootstrap-result.json"
    assert inspect_bootstrap_result(result_path)["state"] == "missing_result"

    result_path.write_text("{", encoding="utf-8")
    assert inspect_bootstrap_result(result_path)["state"] == "malformed_result"

    result_path.write_text(
        json.dumps(_bootstrap_result(tmp_path, completed=False)),
        encoding="utf-8",
    )
    assert inspect_bootstrap_result(result_path)["state"] == "incomplete"


def test_host_checker_rejects_missing_or_timed_out_guest_result(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    evidence_dir = tmp_path / "evidence"
    _write_successful_guest_evidence(output_dir, evidence_dir)
    (evidence_dir / "bootstrap-result.json").unlink()

    assert inspect_guest_evidence(output_dir, evidence_dir)["state"] == "missing_result"
    assert inspect_guest_evidence(output_dir, evidence_dir, timed_out=True)["state"] == "timed_out"


@pytest.mark.parametrize(
    ("status", "completed", "bootstrap_code", "harness_code", "expected"),
    [
        ("bootstrap_failed", True, 10, None, "bootstrap_failed"),
        ("harness_failed", True, 23, 23, "harness_failed"),
        ("passed", False, 0, 0, "incomplete"),
    ],
)
def test_host_checker_rejects_failed_or_incomplete_guest_result(
    tmp_path: Path,
    status: str,
    completed: bool,
    bootstrap_code: int,
    harness_code: int | None,
    expected: str,
) -> None:
    output_dir = tmp_path / "output"
    evidence_dir = tmp_path / "evidence"
    _write_successful_guest_evidence(output_dir, evidence_dir)
    failed_result = _bootstrap_result(
        evidence_dir,
        status=status,
        completed=completed,
        bootstrapper_exit_code=bootstrap_code,
        harness_exit_code=harness_code,
        exception={"kind": "synthetic", "message": "failed", "stage": "test"},
    )
    (evidence_dir / "bootstrap-result.json").write_text(
        json.dumps(failed_result),
        encoding="utf-8",
    )

    assert inspect_guest_evidence(output_dir, evidence_dir)["state"] == expected


def test_host_checker_accepts_only_complete_matching_guest_evidence(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    evidence_dir = tmp_path / "evidence"
    _write_successful_guest_evidence(output_dir, evidence_dir)

    assert inspect_guest_evidence(output_dir, evidence_dir)["state"] == "passed"

    (evidence_dir / "bootstrap.log").write_text("bootstrap_started\n", encoding="utf-8")
    assert inspect_guest_evidence(output_dir, evidence_dir)["state"] == "harness_failed"
