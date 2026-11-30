from datetime import UTC, datetime

import pytest

from lacuna.util.time import ensure_utc, format_utc, parse_utc


def test_parse_utc_accepts_z_offsets_and_truncates_seventh_digit() -> None:
    assert parse_utc("2026-11-30T12:00:00Z") == datetime(2026, 11, 30, 12, tzinfo=UTC)
    assert parse_utc("2026-11-30T14:00:00+02:00") == datetime(
        2026, 11, 30, 12, tzinfo=UTC
    )
    assert parse_utc("2026-11-30T12:00:00.1234567Z").microsecond == 123456


def test_time_rejects_naive_values_and_formats_normalized_utc() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        parse_utc("2026-11-30T12:00:00")
    with pytest.raises(ValueError, match="timezone-aware"):
        ensure_utc(datetime(2026, 11, 30))
    assert format_utc(parse_utc("2026-11-30T14:00:00+02:00")) == "2026-11-30T12:00:00Z"
