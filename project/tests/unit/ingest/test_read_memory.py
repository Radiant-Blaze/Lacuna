import tracemalloc
from pathlib import Path

from lacuna.ingest._decode import read_source_bytes
from lacuna.security.limits import Limits


def test_small_source_read_does_not_reserve_the_source_limit(tmp_path: Path) -> None:
    source = tmp_path / "small.jsonl"
    expected = b'{"event_code":1}\n'
    source.write_bytes(expected)

    tracemalloc.start()
    try:
        actual = read_source_bytes(source, Limits())
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert actual == expected
    assert peak_bytes < 16 * 1024**2
