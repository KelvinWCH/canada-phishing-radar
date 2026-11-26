from datetime import UTC, date, datetime, timedelta

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.site.publishing_window import PublishingWindow
from tests.examples.site_snapshot_examples import NOW

WINDOW = PublishingWindow(NOW)


def test_the_window_is_the_30_utc_days_ending_on_the_snapshots_day() -> None:
    assert (WINDOW.start_date, WINDOW.end_date) == (date(2026, 11, 10), date(2026, 12, 9))
    assert len(WINDOW.dates) == 30
    assert WINDOW.dates[0] == WINDOW.start_date
    assert WINDOW.includes(date(2026, 11, 10))
    assert not WINDOW.includes(date(2026, 11, 9))
    assert not WINDOW.includes(date(2026, 12, 10))


def test_the_last_day_includes_exactly_24_hours_ago() -> None:
    assert WINDOW.is_within_last_day(NOW - timedelta(days=1))
    assert not WINDOW.is_within_last_day(NOW - timedelta(days=1, seconds=1))


def test_the_window_needs_a_utc_time() -> None:
    with pytest.raises(InvalidValueError):
        PublishingWindow(datetime(2026, 12, 9, 5, 0))  # noqa: DTZ001
    assert PublishingWindow(datetime(2026, 12, 9, 23, 59, tzinfo=UTC)).end_date == date(2026, 12, 9)
