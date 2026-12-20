"""Check pytest output and process status from a Windows Sandbox run."""

from __future__ import annotations

import argparse
import codecs
import json
import re
from pathlib import Path
from typing import Any

_SUMMARY = re.compile(r"\b\d+\s+(?:passed|failed|error|errors|skipped|xfailed|xpassed)\b")
_EXIT_CODE = re.compile(r"\s*EXIT_CODE=(\d+)\s*\Z")
_CHECKER_EXIT_CODE = re.compile(r"\s*CHECKER_EXIT_CODE=(\d+)\s*\Z")


def _read_output(path: Path) -> str:
    data = path.read_bytes()
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    if data.startswith(codecs.BOM_UTF8):
        return data.decode("utf-8-sig", errors="replace")
    return data.decode("utf-8", errors="replace")


def inspect_output(output_dir: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "output_dir": str(output_dir),
        "state": "missing_output_dir",
        "exit_code": None,
        "pytest_summary": None,
    }
    if not output_dir.is_dir():
        return result

    pytest_file = output_dir / "pytest.txt"
    status_file = output_dir / "status.txt"
    output = _read_output(pytest_file) if pytest_file.is_file() else ""
    summaries = [line.strip().strip("= ") for line in output.splitlines() if _SUMMARY.search(line)]
    result["pytest_output_exists"] = pytest_file.is_file()
    result["pytest_output_bytes"] = pytest_file.stat().st_size if pytest_file.is_file() else 0
    result["pytest_summary"] = summaries[-1] if summaries else None
    result["status_file_exists"] = status_file.is_file()

    if status_file.is_file():
        match = re.fullmatch(r"\s*EXIT_CODE=(\d+)\s*", status_file.read_text(encoding="ascii"))
        if match:
            result["exit_code"] = int(match.group(1))

    if result["exit_code"] is None:
        result["state"] = "incomplete"
    elif result["exit_code"] != 0:
        result["state"] = "failed"
    elif result["pytest_summary"] is None:
        result["state"] = "incomplete"
    else:
        result["state"] = "passed"
    return result


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def inspect_bootstrap_result(result_path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "result_path": str(result_path),
        "state": "missing_result",
        "status": None,
        "bootstrapper_exit_code": None,
        "harness_exit_code": None,
    }
    if not result_path.is_file():
        return result

    try:
        raw = json.loads(
            result_path.read_text(encoding="utf-8-sig"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        result["state"] = "malformed_result"
        result["error"] = str(exc)
        return result

    if not isinstance(raw, dict):
        result["state"] = "malformed_result"
        result["error"] = "bootstrap result must be a JSON object"
        return result

    result["status"] = raw.get("status")
    result["bootstrapper_exit_code"] = raw.get("bootstrapper_exit_code")
    result["harness_exit_code"] = raw.get("harness_exit_code")

    required_strings = (
        "started_at",
        "completed_at",
        "stage",
        "powershell_version",
        "powershell_executable",
        "powershell_edition",
        "guest_identity",
        "harness_path",
        "working_directory",
        "output_directory",
        "stdout_path",
        "stderr_path",
    )
    if (
        isinstance(raw.get("schema_version"), bool)
        or raw.get("schema_version") != 1
        or raw.get("completed") is not True
        or any(not isinstance(raw.get(key), str) or not raw[key] for key in required_strings)
        or not isinstance(raw.get("operating_system"), dict)
        or any(
            not isinstance(raw["operating_system"].get(key), str)
            or not raw["operating_system"][key]
            for key in ("product_name", "build", "version")
        )
        or raw["powershell_edition"] != "Desktop"
        or not raw["powershell_version"].startswith("5.1")
    ):
        result["state"] = "incomplete"
        result["error"] = "bootstrap result is incomplete or has an unsupported runtime"
        return result

    bootstrap_code = raw.get("bootstrapper_exit_code")
    harness_code = raw.get("harness_exit_code")
    if isinstance(bootstrap_code, bool) or not isinstance(bootstrap_code, int):
        result["state"] = "malformed_result"
        result["error"] = "bootstrapper_exit_code must be an integer"
        return result

    status = raw["status"]
    if status == "passed":
        if (
            bootstrap_code == 0
            and isinstance(harness_code, int)
            and not isinstance(harness_code, bool)
            and harness_code == 0
            and raw["stage"] == "harness_completed"
            and raw.get("exception") is None
        ):
            result["state"] = "passed"
        else:
            result["state"] = "malformed_result"
            result["error"] = "passed result has nonzero exit codes or an exception"
    elif status == "harness_failed":
        if (
            isinstance(harness_code, int)
            and not isinstance(harness_code, bool)
            and harness_code != 0
            and bootstrap_code == harness_code
        ):
            result["state"] = "harness_failed"
        else:
            result["state"] = "malformed_result"
            result["error"] = "harness_failed result has inconsistent exit codes"
    elif status == "bootstrap_failed":
        if bootstrap_code != 0 and isinstance(raw.get("exception"), dict):
            result["state"] = "bootstrap_failed"
        else:
            result["state"] = "malformed_result"
            result["error"] = "bootstrap_failed result lacks an exception or nonzero exit code"
    else:
        result["state"] = "malformed_result"
        result["error"] = "unknown bootstrap status"
    return result


def inspect_guest_evidence(
    output_dir: Path,
    evidence_dir: Path,
    *,
    timed_out: bool = False,
) -> dict[str, Any]:
    harness = inspect_output(output_dir)
    bootstrap = inspect_bootstrap_result(evidence_dir / "bootstrap-result.json")
    result: dict[str, Any] = {
        "output_dir": str(output_dir),
        "evidence_dir": str(evidence_dir),
        "state": "incomplete",
        "harness": harness,
        "bootstrap": bootstrap,
    }
    if timed_out:
        result["state"] = "timed_out"
        return result

    if bootstrap["state"] == "missing_result":
        result["state"] = "missing_result"
        return result
    if bootstrap["state"] == "malformed_result":
        result["state"] = "malformed_result"
        return result
    if bootstrap["state"] == "bootstrap_failed":
        result["state"] = "bootstrap_failed"
        return result
    if bootstrap["state"] == "harness_failed":
        result["state"] = "harness_failed"
        return result
    if bootstrap["state"] != "passed":
        result["state"] = "incomplete"
        return result

    if harness["state"] != "passed":
        result["state"] = "harness_failed" if harness["state"] == "failed" else "incomplete"
        return result

    checker_status_path = output_dir / "checker-status.txt"
    check_path = output_dir / "check.json"
    bootstrap_log_path = evidence_dir / "bootstrap.log"
    stdout_path = evidence_dir / "harness.stdout.txt"
    stderr_path = evidence_dir / "harness.stderr.txt"
    if not all(
        path.is_file()
        for path in (
            checker_status_path,
            check_path,
            bootstrap_log_path,
            stdout_path,
            stderr_path,
        )
    ):
        result["state"] = "incomplete"
        return result

    try:
        checker_status = checker_status_path.read_text(encoding="ascii")
        status_match = _CHECKER_EXIT_CODE.fullmatch(checker_status)
        guest_check = json.loads(
            check_path.read_text(encoding="utf-8-sig"),
            object_pairs_hook=_reject_duplicate_keys,
        )
        bootstrap_log = bootstrap_log_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        result["state"] = "malformed_result"
        return result

    required_log_entries = (
        "bootstrap_started ",
        "runtime_validated ",
        "harness_resolved ",
        "harness_process_starting",
        "harness_process_completed exit_code=0",
        "bootstrap_completed status=passed exit_code=0",
    )
    if (
        status_match is None
        or int(status_match.group(1)) != 0
        or not isinstance(guest_check, dict)
        or guest_check.get("state") != "passed"
        or isinstance(guest_check.get("exit_code"), bool)
        or guest_check.get("exit_code") != 0
        or guest_check.get("pytest_summary") != harness["pytest_summary"]
        or any(entry not in bootstrap_log for entry in required_log_entries)
    ):
        result["state"] = "harness_failed"
        return result

    result["state"] = "passed"
    result["pytest_summary"] = harness["pytest_summary"]
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path(r"C:\Lacuna\out"))
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--require-guest-result", action="store_true")
    parser.add_argument("--timed-out", action="store_true")
    args = parser.parse_args(argv)
    if args.require_guest_result:
        if args.evidence_dir is None:
            parser.error("--evidence-dir is required with --require-guest-result")
        result = inspect_guest_evidence(
            args.output_dir,
            args.evidence_dir,
            timed_out=args.timed_out,
        )
    else:
        result = inspect_output(args.output_dir)
    print(json.dumps(result, sort_keys=True))
    return (
        0
        if result["state"] == "passed"
        else 1
        if result["state"]
        in {
            "bootstrap_failed",
            "harness_failed",
        }
        else 2
    )


if __name__ == "__main__":
    raise SystemExit(main())
