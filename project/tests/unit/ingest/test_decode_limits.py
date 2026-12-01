from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from lacuna.ingest._decode import ParseError, read_json, read_jsonl, read_source_bytes
from lacuna.security.limits import Limits


def test_read_source_bytes_bounds_read_after_size_check_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_path = tmp_path / "source.json"
    source_path.write_bytes(b"0123456789")
    original_stat = Path.stat
    original_open = Path.open
    read_sizes: list[int] = []

    class ReadRecorder:
        def __init__(self, wrapped: object) -> None:
            self.wrapped = wrapped

        def __enter__(self) -> ReadRecorder:
            self.wrapped.__enter__()  # type: ignore[attr-defined]
            return self

        def __exit__(self, *args: object) -> None:
            self.wrapped.__exit__(*args)  # type: ignore[attr-defined]

        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return self.wrapped.read(size)  # type: ignore[attr-defined,no-any-return]

    def fake_stat(path: Path, *args: object, **kwargs: object) -> object:
        if path == source_path:
            return SimpleNamespace(st_size=0)
        return original_stat(path, *args, **kwargs)

    def recording_open(path: Path, *args: object, **kwargs: object) -> ReadRecorder:
        return ReadRecorder(original_open(path, *args, **kwargs))

    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(Path, "open", recording_open)

    with pytest.raises(ParseError, match="source changed size while reading"):
        read_source_bytes(source_path, Limits(source_bytes=4))

    assert read_sizes == [1]


def test_read_jsonl_warns_on_duplicate_keys_nonfinite_values_and_long_lines(
    tmp_path: Path,
) -> None:
    source_path = tmp_path / "events.jsonl"
    source_path.write_text(
        "\n".join(
            (
                "",
                '{"duplicate":1,"duplicate":2}',
                '{"value":NaN}',
                "x" * 60,
                '{"valid":true}',
                "",
            )
        ),
        encoding="utf-8",
    )

    rows = list(read_jsonl(source_path, Limits(line_chars=50)))

    assert rows[0] == (1, None, None)
    assert rows[1][0] == 2 and "duplicate JSON key" in (rows[1][2] or "")
    assert rows[2] == (3, None, "non-finite JSON number is not allowed: NaN")
    assert rows[3] == (4, None, "line exceeds limit (50 characters)")
    assert rows[4] == (5, {"valid": True}, None)


def test_read_json_reports_malformed_json_with_a_source_offset(tmp_path: Path) -> None:
    source_path = tmp_path / "source.json"
    source_path.write_text("{", encoding="utf-8")

    with pytest.raises(ParseError, match="at byte offset"):
        read_json(source_path, Limits())


def test_read_json_rejects_duplicate_keys(tmp_path: Path) -> None:
    source_path = tmp_path / "source.json"
    source_path.write_text('{"duplicate":1,"duplicate":2}', encoding="utf-8")

    with pytest.raises(ParseError, match="duplicate JSON key"):
        read_json(source_path, Limits())
