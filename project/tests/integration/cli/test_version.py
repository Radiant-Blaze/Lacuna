from lacuna.cli import main


def test_version_subcommand_and_flag(capsys) -> None:
    assert main(["version"]) == 0
    assert capsys.readouterr().out == "lacuna 0.4.0.dev0\n"
    assert main(["--version"]) == 0
    assert capsys.readouterr().out == "lacuna 0.4.0.dev0\n"
