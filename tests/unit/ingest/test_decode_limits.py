from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from lacuna.ingest._decode import ParseError, read_source_bytes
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

    with pytest.raises(ParseError, match="source exceeds size limit"):
        read_source_bytes(source_path, Limits(source_bytes=4))

    assert read_sizes == [5]
