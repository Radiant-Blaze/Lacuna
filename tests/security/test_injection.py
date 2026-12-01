from datetime import UTC, datetime
from pathlib import Path

from fixtures.builders import BundleBuilder, ChannelSpec, EventSpec

from lacuna.cli import main
from lacuna.security.text import excerpt


def test_console_sanitizes_ansi_and_html_report_escapes_payload(tmp_path: Path, capsys) -> None:
    fixture = tmp_path / "hostile-bundle"
    builder = BundleBuilder(
        fixture,
        host={"name": "<script>alert(1)</script>|=cmd"},
    )
    when = datetime(2026, 11, 29, 12, tzinfo=UTC)
    builder.add_evtx(
        "security",
        "Security",
        [
            EventSpec(
                timestamp=when,
                event_code=1102,
                channel="Security",
                user="<script>alert(1)</script>",
                fields={"Message": "</td><td>\x1b[2J ` | =cmd"},
            )
        ],
    )
    builder.add_channels([ChannelSpec("Security")])
    builder.write()
    assert excerpt("evidence\x1b[2J\x00\u202e", 300) == "evidence\u202e"
    output = tmp_path / "report"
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
    console = capsys.readouterr().out
    html = (output / "report.html").read_text(encoding="utf-8")
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert "\x1b" not in console
    assert "<script>" not in html.casefold()
    assert "&lt;script&gt;" in html
    assert "<script>" not in markdown.casefold()
    assert "&lt;script&gt;" in markdown
    assert "Content-Security-Policy" in html
