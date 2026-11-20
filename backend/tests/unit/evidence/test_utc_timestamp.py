from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.utc_timestamp import format_utc_timestamp, parse_utc_timestamp


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-12-09T05:00:00Z", datetime(2026, 12, 9, 5, 0, tzinfo=UTC)),
        ("2026-12-09T05:00:00.250Z", datetime(2026, 12, 9, 5, 0, 0, 250000, tzinfo=UTC)),
        ("2026-12-09T00:30:00-05:00", datetime(2026, 12, 9, 5, 30, tzinfo=UTC)),
    ],
)
def test_parse_utc_timestamp_converts_any_explicit_offset_to_utc(text: str, expected: datetime) -> None:
    parsed = parse_utc_timestamp(text)

    assert parsed == expected
    assert parsed.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "text", ["2026-12-09T05:00:00", "2026-12-09", "tomorrow", "", "2026-13-01T00:00:00Z"]
)
def test_parse_utc_timestamp_rejects_text_without_a_known_zone(text: str) -> None:
    with pytest.raises(InvalidValueError):
        parse_utc_timestamp(text)


@pytest.mark.parametrize("text", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_parse_utc_timestamp_rejects_a_moment_outside_the_calendar_once_in_utc(text: str) -> None:
    with pytest.raises(InvalidValueError, match="out of range"):
        parse_utc_timestamp(text)


def test_format_utc_timestamp_writes_seconds_and_a_z() -> None:
    moment = datetime(2026, 12, 9, 0, 30, 15, 999999, tzinfo=timezone(timedelta(hours=-5)))

    assert format_utc_timestamp(moment) == "2026-12-09T05:30:15Z"


@given(st.datetimes(timezones=st.just(UTC)))
def test_format_then_parse_round_trips_to_the_second(moment: datetime) -> None:
    assert parse_utc_timestamp(format_utc_timestamp(moment)) == moment.replace(microsecond=0)
