import json
from pathlib import Path

import jsonschema

from Lacuna.cli import main


def test_analyze_writes_all_formats_and_explain(tmp_path: Path, capsys) -> None:
    fixture = Path("project/tests/fixtures/bundles/clear_security")
    out = tmp_path / "reports"
    assert (
        main(
            [
                "analyze",
                str(fixture),
                "-o",
                str(out),
                "--format",
                "json,md,html",
                "--now",
                "2026-11-30T12:00:00Z",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (out / "report.json").is_file()
    assert (out / "report.md").is_file()
    assert (out / "report.html").is_file()

    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["schema"] == "lacuna.report/1"
    instance_id = report["findings"][0]["instance_id"]
    assert main(["explain", str(out / "report.json"), instance_id, "--json"]) == 0
    explained = json.loads(capsys.readouterr().out)
    assert explained["instance_id"] == instance_id


def test_format_and_output_inside_bundle_usage_errors(tmp_path: Path, capsys) -> None:
    fixture = Path("project/tests/fixtures/bundles/clear_security")
    assert main(["analyze", str(fixture), "-o", str(tmp_path), "--format", ""]) == 2
    assert "--format" in capsys.readouterr().err

    out = fixture / "report-output"
    assert (
        main(
            [
                "analyze",
                str(fixture),
                "-o",
                str(out),
                "--now",
                "2026-11-30T12:00:00Z",
            ]
        )
        == 2
    )


def test_report_json_validates_against_owned_schema(
    tmp_path: Path,
) -> None:
    fixture = Path("project/tests/fixtures/bundles/clear_security")
    out = tmp_path / "reports"
    assert (
        main(
            [
                "analyze",
                str(fixture),
                "-o",
                str(out),
                "--format",
                "json",
                "--now",
                "2026-11-30T12:00:00Z",
            ]
        )
        == 0
    )
    document = json.loads((out / "report.json").read_text(encoding="utf-8"))
    schema = json.loads(
        Path("project/tests/integration/cli/report.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(document, schema)
