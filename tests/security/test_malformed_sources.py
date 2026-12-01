import json
from pathlib import Path

from fixtures.builders import BundleBuilder

from lacuna.cli import main


def test_malformed_sources_are_isolated_and_analysis_finishes(tmp_path: Path, capsys) -> None:
    bundle = tmp_path / "malformed"
    builder = BundleBuilder(bundle)
    invalid = {
        "evtx_xml": b"<Events><Event>",
        "auditpol_csv": b'"unterminated field\n',
        "channels_json": b"{",
        "host_json": b"{",
        "file_listing_json": b"{",
        "reg_text": b"\xff\xfe\x00",
        "jsonl_events": b"not-json\n",
    }
    for index, (kind, content) in enumerate(invalid.items()):
        builder.add_raw_source(
            f"malformed-{index}",
            kind,
            f"sources/malformed-{index}.bin",
            content,
            channel="Security" if kind == "evtx_xml" else None,
        )
    builder.write()

    output = tmp_path / "report"
    result = main(
        [
            "analyze",
            str(bundle),
            "-o",
            str(output),
            "--format",
            "json",
            "--now",
            "2026-11-30T12:00:00Z",
        ]
    )
    captured = capsys.readouterr()
    assert result == 0
    assert "Traceback" not in captured.err
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    assert len(report["sources"]) == 7
    assert sum(source["state"] == "unavailable" for source in report["sources"]) >= 5
    assert any(finding["finding_id"] == "LAC-EV-013" for finding in report["findings"])
