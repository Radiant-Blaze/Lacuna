from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import statistics
import subprocess
import sys
import sysconfig
import tempfile
import time
from ctypes import wintypes
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FIXED_NOW = "2026-11-30T12:00:00Z"


class ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _build_bundle(bundle: Path) -> None:
    sys.path.insert(0, str(PROJECT_ROOT / "tests"))
    from fixtures.builders import BundleBuilder, EventSpec, FileSpec

    builder = BundleBuilder(bundle)
    start = datetime(2026, 11, 29, tzinfo=UTC)
    channels = (
        ("security", "Security"),
        ("system", "System"),
        ("sysmon", "Microsoft-Windows-Sysmon/Operational"),
        ("powershell", "Microsoft-Windows-PowerShell/Operational"),
    )
    for source_id, channel in channels:
        events = (
            EventSpec(
                timestamp=start + timedelta(seconds=index % 86_400),
                event_code=4688 if source_id == "security" else 1,
                channel=channel,
                record_id=index + 1,
                fields={"ProcessName": f"process-{index % 100}.exe"},
            )
            for index in range(25_000)
        )
        builder.add_jsonl(source_id, events)
    builder.add_file_listing(
        "prefetch",
        "prefetch",
        (FileSpec(f"APP{index:05}.pf", modified_utc=start) for index in range(10_000)),
    )
    builder.write()


def _peak_working_set(process: subprocess.Popen[bytes]) -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    open_process = kernel32.OpenProcess
    open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    open_process.restype = wintypes.HANDLE
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL
    handle = open_process(0x0400 | 0x0010, False, process.pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        stdout, stderr = process.communicate()
        if process.returncode != 0:
            detail = stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(
                f"command exited {process.returncode}: {detail or stdout.decode(errors='replace')}"
            )
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        get_memory_info = psapi.GetProcessMemoryInfo
        get_memory_info.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        get_memory_info.restype = wintypes.BOOL
        if not get_memory_info(handle, ctypes.byref(counters), counters.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(counters.PeakWorkingSetSize)
    finally:
        if not close_handle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def _measure(command: list[str], cwd: Path, environment: dict[str, str]) -> dict[str, float]:
    began = time.perf_counter()
    process = subprocess.Popen(
        command,
        cwd=cwd,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        peak_bytes = _peak_working_set(process)
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.communicate()
        raise
    return {
        "seconds": time.perf_counter() - began,
        "peak_working_set_mib": peak_bytes / 1024**2,
    }


def _make_environment(temp_dir: Path) -> dict[str, str]:
    environment = os.environ.copy()
    system_root = environment.get("SystemRoot") or environment.get("WINDIR")
    if system_root is None:
        get_windows_directory = ctypes.WinDLL("kernel32", use_last_error=True).GetWindowsDirectoryW
        get_windows_directory.argtypes = [wintypes.LPWSTR, wintypes.UINT]
        get_windows_directory.restype = wintypes.UINT
        buffer = ctypes.create_unicode_buffer(32768)
        length = get_windows_directory(buffer, len(buffer))
        if not length or length >= len(buffer):
            raise ctypes.WinError(ctypes.get_last_error())
        system_root = buffer.value
    environment["SystemRoot"] = system_root
    environment["WINDIR"] = system_root
    environment["PATH"] = os.pathsep.join(
        [
            str(Path(system_root) / "System32"),
            str(Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0"),
        ]
    )
    environment.pop("PYTHONHOME", None)
    environment.pop("PYTHONPATH", None)
    environment["TEMP"] = str(temp_dir)
    environment["TMP"] = str(temp_dir)
    return environment


def _measure_mode(
    mode: str,
    executable: Path | None,
    bundle: Path,
    cwd: Path,
    outputs: Path,
    environment: dict[str, str],
) -> dict[str, Any]:
    if mode == "python":
        python_executable = Path(getattr(sys, "_base_executable", sys.executable)).resolve()
        site_packages = Path(sysconfig.get_paths()["purelib"]).resolve()
        prefix = [str(python_executable), "-m", "lacuna"]
        mode_environment = environment.copy()
        mode_environment["PYTHONPATH"] = os.pathsep.join(
            [str(PROJECT_ROOT / "src"), str(site_packages)]
        )
    elif executable is not None:
        prefix = [str(executable)]
        mode_environment = environment
    else:
        raise ValueError(f"executable is required for mode {mode!r}")
    measurements: dict[str, list[dict[str, float]]] = {
        "startup": [],
        "verify": [],
        "analyze": [],
    }
    report_bytes: list[bytes] = []
    for index in range(3):
        measurements["startup"].append(_measure(prefix + ["version"], cwd, mode_environment))
        measurements["verify"].append(
            _measure(prefix + ["verify", str(bundle)], cwd, mode_environment)
        )
        output = outputs / f"{mode}-{index + 1}"
        output.mkdir()
        measurements["analyze"].append(
            _measure(
                prefix
                + [
                    "analyze",
                    str(bundle),
                    "-o",
                    str(output),
                    "--format",
                    "json",
                    "--now",
                    FIXED_NOW,
                ],
                cwd,
                mode_environment,
            )
        )
        report_bytes.append((output / "report.json").read_bytes())
    if report_bytes[0] != report_bytes[1] or report_bytes[0] != report_bytes[2]:
        raise RuntimeError(f"{mode} analysis output was not byte-identical across runs")
    return {
        task: {
            "runs_seconds": [round(row["seconds"], 3) for row in rows],
            "median_seconds": round(statistics.median(row["seconds"] for row in rows), 3),
            "runs_peak_working_set_mib": [round(row["peak_working_set_mib"], 1) for row in rows],
            "median_peak_working_set_mib": round(
                statistics.median(row["peak_working_set_mib"] for row in rows), 1
            ),
        }
        for task, rows in measurements.items()
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare the Python CLI and standalone Lacuna executable on Windows."
    )
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args(argv)
    if os.name != "nt":
        parser.error("this benchmark requires Windows")
    executable = args.exe.resolve(strict=True)
    if not executable.is_file():
        parser.error("--exe must refer to a file")

    with tempfile.TemporaryDirectory(prefix="lacuna-measure-") as temporary:
        root = Path(temporary)
        bundle = root / "synthetic-100k"
        cwd = root / "working-directory"
        outputs = root / "outputs"
        temp_dir = root / "runtime-temp"
        cwd.mkdir()
        outputs.mkdir()
        temp_dir.mkdir()
        _build_bundle(bundle)
        environment = _make_environment(temp_dir)
        python_results = _measure_mode("python", None, bundle, cwd, outputs, environment)
        executable_results = _measure_mode("exe", executable, bundle, cwd, outputs, environment)
        if (outputs / "python-1" / "report.json").read_bytes() != (
            outputs / "exe-1" / "report.json"
        ).read_bytes():
            raise RuntimeError("Python and standalone analysis reports differ")
        temp_file_count = sum(1 for _ in temp_dir.iterdir())
        if temp_file_count:
            raise RuntimeError("runtime temporary directory was not empty after execution")
        result = {
            "python_version": sys.version.split()[0],
            "operating_system": platform.platform(),
            "iterations": 3,
            "event_count": 100_000,
            "prefetch_file_count": 10_000,
            "cwd_independent": True,
            "temp_files_after_runs": temp_file_count,
            "python_cli": python_results,
            "standalone_exe": executable_results,
        }
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
