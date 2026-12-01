import re
import unicodedata

_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-_])")


def strip_ansi(value: str) -> str:
    return _ANSI.sub("", value)


def strip_control(value: str) -> str:
    return "".join(
        character for character in value if unicodedata.category(character) not in {"Cc", "Cs"}
    )


def truncate(value: str, max_chars: int) -> str:
    if max_chars < 0:
        raise ValueError("max_chars must be non-negative")
    if len(value) <= max_chars:
        return value
    if max_chars == 0:
        return ""
    if max_chars == 1:
        return "…"
    return value[: max_chars - 1] + "…"


def excerpt(value: str, max_chars: int = 300) -> str:
    return truncate(strip_control(strip_ansi(value)), max_chars)
