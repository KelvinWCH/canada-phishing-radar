from collections.abc import Mapping, Sequence
from typing import override

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.interfaces.phishing_feed import PhishingFeed
from phishing_radar.feeds.models.reported_url import FeedSnapshot, ReportedUrl


class FakePhishingFeed(PhishingFeed):
    """Lists ``urls`` seen now, or raises ``error``; counts its fetches."""

    def __init__(
        self,
        source: SightingSource,
        clock: Clock,
        *,
        urls: Sequence[str] = (),
        target_text_by_url: Mapping[str, str] | None = None,
        error: Exception | None = None,
    ) -> None:
        self._source = source
        self._clock = clock
        self.urls = list(urls)
        self._target_text_by_url = dict(target_text_by_url or {})
        self.error = error
        self.skipped_line_count = 0
        self.fetch_count = 0

    @property
    @override
    def source(self) -> SightingSource:
        return self._source

    @override
    def fetch_reported_urls(self) -> FeedSnapshot:
        self.fetch_count += 1
        if self.error is not None:
            raise self.error
        now = self._clock.now()
        reported_urls = tuple(
            ReportedUrl(
                url=Url.parse(url),
                source=self._source,
                seen_at=now,
                target_text=self._target_text_by_url.get(url),
            )
            for url in self.urls
        )
        return FeedSnapshot(
            source=self._source,
            fetched_at=now,
            reported_urls=reported_urls,
            skipped_line_count=self.skipped_line_count,
        )
