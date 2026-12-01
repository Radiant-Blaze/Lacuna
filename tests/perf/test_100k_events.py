import json
import time
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fixtures.builders import BundleBuilder, EventSpec, FileSpec

from lacuna.cli import main


@pytest.mark.slow
@pytest.mark.perf
def test_100k_event_bundle_performance_and_determinism(tmp_path: Path) -> None:
    root = tmp_path / "bundle"
    builder = BundleBuilder(root)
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

    outputs = (tmp_path / "out-one", tmp_path / "out-two")
    began = time.perf_counter()
    result = main(
        [
            "analyze",
            str(root),
            "-o",
            str(outputs[0]),
            "--format",
            "json",
            "--now",
            "2026-11-30T12:00:00Z",
        ]
    )
    elapsed = time.perf_counter() - began
    assert result == 0

    tracemalloc.start()
    memory_output = tmp_path / "out-memory"
    memory_result = main(
        [
            "analyze",
            str(root),
            "-o",
            str(memory_output),
            "--format",
            "json",
            "--now",
            "2026-11-30T12:00:00Z",
        ]
    )
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert memory_result == 0
    assert elapsed < 20, f"100k events took {elapsed:.2f}s (20s safety bound)"
    assert peak_bytes < 1024**3
    assert (
        main(
            [
                "analyze",
                str(root),
                "-o",
                str(outputs[1]),
                "--format",
                "json",
                "--now",
                "2026-11-30T12:00:00Z",
            ]
        )
        == 0
    )
    assert (outputs[0] / "report.json").read_bytes() == (outputs[1] / "report.json").read_bytes()
    assert (outputs[0] / "report.json").read_bytes() == (memory_output / "report.json").read_bytes()
    document = json.loads((outputs[0] / "report.json").read_text(encoding="utf-8"))
    assert all(finding["evidence"] for finding in document["findings"])
    print(
        f"100k events: {elapsed:.2f}s, {100_000 / elapsed:.0f} events/s, "
        f"Python peak {peak_bytes / 1024**2:.1f} MiB"
    )
