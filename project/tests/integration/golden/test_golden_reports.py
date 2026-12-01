import hashlib
from pathlib import Path

from lacuna.cli import main

_CLEAN_GOLDEN_SHA256 = {
    "report.json": "d5c44f12846ca8c9b2e01f1dcfbd91b7424fce3ddb7d0dae72b73851d002d628",
    "report.md": "5b9555af13eca8e534000e108aecf7ad5416022754ff2920ee3e73464b3f5aad",
    "report.html": "0d3e868b115e7d0e80cb7131b30af78741a874495b96b69bc0f563970a14e2f8",
}


def test_clear_security_reports_match_golden(tmp_path: Path) -> None:
    fixture = Path("project/tests/fixtures/bundles/clear_security")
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

    golden = Path("project/tests/integration/golden/clear_security")
    for filename in ("report.json", "report.md", "report.html"):
        expected = (golden / filename).read_bytes()
        assert (first / filename).read_bytes() == expected
        assert (second / filename).read_bytes() == expected


def test_clean_minimal_reports_match_golden_hashes(tmp_path: Path) -> None:
    outputs = (tmp_path / "clean-one", tmp_path / "clean-two")
    fixture = Path("project/tests/fixtures/bundles/clean_minimal")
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
