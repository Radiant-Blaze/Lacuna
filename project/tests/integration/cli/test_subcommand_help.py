import io
import sys

import pytest

from Lacuna.cli import main


@pytest.mark.parametrize(
    "command",
    ("version", "verify", "sources", "analyze", "explain", "catalog", "collect"),
)
def test_subcommand_help_documents_behavior_and_example(command: str, capsys) -> None:
    assert main([command, "--help"]) == 0
    help_text = capsys.readouterr().out

    assert help_text.startswith(f"usage: lacuna {command} ")
    assert "Reads:" in help_text
    assert "Writes:" in help_text
    assert "Exit" in help_text
    assert "Example:" in help_text
    assert "project/docs/handbook.md#cli-and-report-ux" in help_text


def test_main_reconfigures_console_streams_for_unicode(monkeypatch: pytest.MonkeyPatch) -> None:
    class UnicodeStream(io.StringIO):
        def __init__(self) -> None:
            super().__init__()
            self.encoding_options: dict[str, object] = {}

        def reconfigure(self, **kwargs: object) -> None:
            self.encoding_options.update(kwargs)

    stdout = UnicodeStream()
    stderr = UnicodeStream()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)

    assert main(["version"]) == 0
    assert stdout.encoding_options == {"encoding": "utf-8", "errors": "backslashreplace"}
    assert stderr.encoding_options == {"encoding": "utf-8", "errors": "backslashreplace"}
