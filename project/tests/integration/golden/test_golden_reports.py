import hashlib
from pathlib import Path

from Lacuna.cli import main

_CLEAN_GOLDEN_SHA256 = {
    "report.json": "d31383f9ea62b86696e92bf8719095c7c9203bbf2f5fafabd53da2c0428bea60",
    "report.md": "d49fea206b392df52b7dfd0a48e701e634ac89bdbb78399a0d30e371fcc54453",
    "report.html": "c30fa4f42824799551a9e684663f99bad9d90bac50a586dd2c57bc7177cf2f89",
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
