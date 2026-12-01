from datetime import UTC, datetime

import pytest

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.feed_snapshot_builder import FeedSnapshotBuilder
from phishing_radar.feeds.models.reported_url import FeedSnapshot, ReportedUrl

FETCHED_AT = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


def _reported_url(url_text: str, target_text: str | None = None) -> ReportedUrl:
    return ReportedUrl(
        url=Url.parse(url_text), source=SightingSource.PHISHTANK, seen_at=FETCHED_AT, target_text=target_text
    )


def test_builder_keeps_the_first_listing_of_each_url_in_feed_order() -> None:
    builder = FeedSnapshotBuilder(source=SightingSource.PHISHTANK, fetched_at=FETCHED_AT)
    builder.add(_reported_url("https://b.example.test/", target_text="First"))
    builder.add(_reported_url("https://a.example.test/"))
    builder.add(_reported_url("https://b.example.test/", target_text="Second"))
    builder.skip_line()
    builder.skip_line()

    snapshot = builder.build()

    assert snapshot == FeedSnapshot(
        source=SightingSource.PHISHTANK,
        fetched_at=FETCHED_AT,
        reported_urls=(
            _reported_url("https://b.example.test/", target_text="First"),
            _reported_url("https://a.example.test/"),
        ),
        skipped_line_count=2,
    )


def test_builder_requires_a_utc_fetch_time() -> None:
    with pytest.raises(InvalidValueError):
        FeedSnapshotBuilder(
            source=SightingSource.PHISHTANK,
            fetched_at=datetime(2026, 12, 9, 5, 0),  # noqa: DTZ001
        )
