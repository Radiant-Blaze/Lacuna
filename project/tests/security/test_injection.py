import json
from datetime import UTC, datetime
from pathlib import Path

from fixtures.builders import BundleBuilder, ChannelSpec, EventSpec

from Lacuna.cli import main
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


def test_explain_sanitizes_all_report_text_and_terminal_controls(tmp_path: Path, capsys) -> None:
    instance_id = "LAC-EV-001:synthetic"
    payload = {
        "schema": "lacuna.report/1",
        "findings": [
            {
                "instance_id": instance_id,
                "title": "Synthetic finding",
                "severity": "low",
                "confidence": "low",
                "category": "integrity",
                "affected_sources": ["\x1b[2Jsource"],
                "trust_effect": "\x1b[31mdegraded",
                "summary": "summary",
                "why_it_matters": "reason",
                "evidence": [],
                "facts": {"\x1b[2Jfact": "value"},
                "alternatives": [],
                "recommendations": [],
                "attack": ["\x1b[2Jattack"],
                "references": ["\x1b]52;c;payload\a"],
            }
        ],
    }
    report = tmp_path / "report.json"
    report.write_text(json.dumps(payload), encoding="utf-8")

    assert main(["explain", str(report), instance_id]) == 0
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "source" in output and "degraded" in output
    assert "fact" in output and "attack" in output and "payload" not in output


def test_explain_rejects_malformed_nested_report(tmp_path: Path, capsys) -> None:
    report = tmp_path / "report.json"
    report.write_text(
        json.dumps(
            {
                "schema": "lacuna.report/1",
                "findings": [
                    {
                        "instance_id": "LAC-EV-001:synthetic",
                        "affected_sources": 7,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    assert main(["explain", str(report), "LAC-EV-001:synthetic"]) == 2
    assert "invalid Lacuna report finding" in capsys.readouterr().err
