from datetime import datetime

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.url import Url
from phishing_radar.common.models.validation import require_utc
from phishing_radar.feeds.models.reported_url import FeedSnapshot, ReportedUrl


class FeedSnapshotBuilder:
    """Keeps each reported URL once, in feed order, and counts the lines that had to be skipped."""

    def __init__(self, *, source: SightingSource, fetched_at: datetime) -> None:
        self._source = source
        self._fetched_at = require_utc(fetched_at, field_name="fetched_at")
        self._reported_url_by_url: dict[Url, ReportedUrl] = {}
        self._skipped_line_count = 0

    def add(self, reported_url: ReportedUrl) -> None:
        self._reported_url_by_url.setdefault(reported_url.url, reported_url)

    def skip_line(self) -> None:
        self._skipped_line_count += 1

    def build(self) -> FeedSnapshot:
        return FeedSnapshot(
            source=self._source,
            fetched_at=self._fetched_at,
            reported_urls=tuple(self._reported_url_by_url.values()),
            skipped_line_count=self._skipped_line_count,
        )
