import re
from datetime import UTC, datetime

_SEVEN_FRACTIONAL_DIGITS = re.compile(r"(?P<head>\.\d{6})\d(?P<tail>(?:Z|[+-]\d{2}:\d{2})?)$")


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC)


def parse_utc(text: str) -> datetime:
    normalized = text.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    normalized = _SEVEN_FRACTIONAL_DIGITS.sub(
        lambda match: match.group("head") + match.group("tail"), normalized
    )
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"invalid ISO 8601 datetime: {text!r}") from exc
    return ensure_utc(parsed)


def format_utc(value: datetime) -> str:
    utc_value = ensure_utc(value)
    return utc_value.replace(microsecond=0).isoformat().replace("+00:00", "Z")
