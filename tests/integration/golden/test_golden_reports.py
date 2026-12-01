from pathlib import Path

from lacuna.cli import main


def test_clear_security_reports_match_golden(tmp_path: Path) -> None:
    fixture = Path("tests/fixtures/bundles/clear_security")
    first = tmp_path / "first"
    second = tmp_path / "second"
    for out in (first, second):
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

    golden = Path("tests/integration/golden/clear_security")
    for filename in ("report.json", "report.md", "report.html"):
        expected = (golden / filename).read_bytes()
        assert (first / filename).read_bytes() == expected
        assert (second / filename).read_bytes() == expected
