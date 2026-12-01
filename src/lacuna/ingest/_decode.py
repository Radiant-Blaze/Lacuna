import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from lacuna.security.limits import Limits


class ParseError(ValueError):
    def __init__(self, message: str, offset: int | None = None) -> None:
        self.offset = offset
        super().__init__(message if offset is None else f"{message} at byte offset {offset}")


def read_source_bytes(path: Path, limits: Limits) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ParseError(f"cannot inspect source: {exc}", 0) from exc
    if size > limits.source_bytes:
        raise ParseError(
            f"source exceeds size limit ({limits.source_bytes} bytes)", limits.source_bytes
        )
    try:
        # Bound the actual read as well as checking the current file size above:
        # a source can grow between stat() and open().
        with path.open("rb") as source:
            data = source.read(limits.source_bytes + 1)
    except OSError as exc:
        raise ParseError(f"cannot read source: {exc}", 0) from exc
    if len(data) > limits.source_bytes:
        raise ParseError(
            f"source exceeds size limit ({limits.source_bytes} bytes)", limits.source_bytes
        )
    return data


def decode_text(data: bytes, *, kind: str) -> str:
    del kind
    if data.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
    elif data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        encoding = "utf-16"
    else:
        encoding = "utf-8"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError as exc:
        raise ParseError(f"invalid text encoding: {exc.reason}", exc.start) from exc
    text = "".join(
        "\ufffd" if character == "\x00" or 0xD800 <= ord(character) <= 0xDFFF else character
        for character in text
    )
    return text


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON number is not allowed: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(
    path: Path,
    limits: Limits,
    *,
    reject_duplicate_keys: bool = True,
) -> Any:
    data = read_source_bytes(path, limits)
    text = decode_text(data, kind="json")
    hook = _reject_duplicate_keys if reject_duplicate_keys else None
    try:
        return json.loads(text, object_pairs_hook=hook, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ParseError("JSON nesting is too deep", 0) from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        offset = getattr(exc, "pos", None)
        raise ParseError(str(exc), offset) from exc
    except ValueError as exc:
        raise ParseError(str(exc), 0) from exc


def read_jsonl(path: Path, limits: Limits) -> Iterator[tuple[int, Any | None, str | None]]:
    data = read_source_bytes(path, limits)
    text = decode_text(data, kind="jsonl")
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            yield line_number, None, None
            continue
        if len(line) > limits.line_chars:
            yield line_number, None, f"line exceeds limit ({limits.line_chars} characters)"
            continue
        try:
            value = json.loads(
                line,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_constant,
            )
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            yield line_number, None, str(exc)
            continue
        yield line_number, value, None
