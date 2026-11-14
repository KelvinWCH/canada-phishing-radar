from datetime import datetime
from typing import Final

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.feed_snapshot_builder import FeedSnapshotBuilder
from phishing_radar.feeds.models.reported_url import MAX_REPORTED_URL_LENGTH, FeedSnapshot, ReportedUrl

COMMENT_PREFIX: Final = "#"


class UrlListParser:
    """Turns a plain-text feed into a snapshot of reported URLs."""

    def __init__(self, source: SightingSource) -> None:
        self._source = source

    def parse(self, body: bytes, *, fetched_at: datetime) -> FeedSnapshot:
        builder = FeedSnapshotBuilder(source=self._source, fetched_at=fetched_at)
        for line in body.decode("utf-8-sig", errors="replace").split("\n"):
            text = line.strip()
            if not text or text.startswith(COMMENT_PREFIX):
                continue
            if len(text) > MAX_REPORTED_URL_LENGTH:
                builder.skip_line()
                continue
            try:
                url = Url.parse(text)
            except InvalidValueError:
                builder.skip_line()
                continue
            builder.add(ReportedUrl(url=url, source=self._source, seen_at=fetched_at))
        return builder.build()
