import pytest

from lacuna.cli import main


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
