import hashlib
from pathlib import Path

from lacuna.cli import main

_CLEAN_GOLDEN_SHA256 = {
    "report.json": "4a4d8e0e0f8252565da2755eb480d891c1bae000a57f53af58749aa7ee3678d5",
    "report.md": "fccb98566bce0923112b2de7c66ffc1f5a67c1a811323ac663749ebebc99cb67",
    "report.html": "c6febf9818725e7f4c53347833548146e857e3c5214237fbf575bbc512f165fc",
}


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


def test_clean_minimal_reports_match_golden_hashes(tmp_path: Path) -> None:
    outputs = (tmp_path / "clean-one", tmp_path / "clean-two")
    fixture = Path("tests/fixtures/bundles/clean_minimal")
    for output in outputs:
        assert (
            main(
                [
                    "analyze",
                    str(fixture),
                    "-o",
                    str(output),
                    "--format",
                    "json,md,html",
                    "--now",
                    "2026-11-30T12:00:00Z",
                ]
            )
            == 0
        )
    for filename, expected_hash in _CLEAN_GOLDEN_SHA256.items():
        first = (outputs[0] / filename).read_bytes()
        second = (outputs[1] / filename).read_bytes()
        assert first == second
        assert hashlib.sha256(first).hexdigest() == expected_hash
