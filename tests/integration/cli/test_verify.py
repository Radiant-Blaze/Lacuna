import json
from pathlib import Path

from fixtures.builders import BundleBuilder

from lacuna.cli import main


def test_verify_clean_text_and_json_output(clean_bundle: Path, capsys) -> None:
    assert main(["verify", str(clean_bundle)]) == 0
    text = capsys.readouterr().out
    assert "Result: OK" in text
    assert "Sources: 10 (10 verified)" in text

    assert main(["verify", str(clean_bundle), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["schema"] == "lacuna.verify/1"
    assert document["verified"] is True
    assert document["issues"] == []


def test_verify_tampered_bundle_exits_three_with_hash_mismatch(
    tmp_path: Path, capsys
) -> None:
    builder = BundleBuilder(tmp_path / "tampered")
    builder.add_raw_source("source", "jsonl_events", "sources/source.jsonl", b"{}\n")
    builder.write()
    builder.tamper("source", mode="byte")
    assert main(["verify", str(builder.root)]) == 3
    assert "hash_mismatch" in capsys.readouterr().out


def test_unknown_command_has_usage_exit_code(capsys) -> None:
    assert main(["not-a-command"]) == 2
    assert "usage:" in capsys.readouterr().err.lower()
