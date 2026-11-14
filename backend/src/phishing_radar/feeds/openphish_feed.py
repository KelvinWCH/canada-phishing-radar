from typing import Final, override

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.feed_downloader import FeedDownloader
from phishing_radar.feeds.interfaces.phishing_feed import PhishingFeed
from phishing_radar.feeds.models.reported_url import FeedSnapshot
from phishing_radar.feeds.url_list_parser import UrlListParser
from phishing_radar.http.interfaces.http_client import HttpClient

OPENPHISH_FEED_URL: Final = Url.parse("https://openphish.com/feed.txt")
OPENPHISH_MAX_BYTES: Final = 8 * 1024 * 1024


class OpenPhishFeed(PhishingFeed):
    """Reads OpenPhish's plain-text community feed of reported phishing URLs."""

    def __init__(
        self,
        *,
        http_client: HttpClient,
        clock: Clock,
        feed_url: Url = OPENPHISH_FEED_URL,
        max_bytes: int = OPENPHISH_MAX_BYTES,
    ) -> None:
        self._downloader = FeedDownloader(http_client=http_client, feed_url=feed_url, max_bytes=max_bytes)
        self._parser = UrlListParser(SightingSource.OPENPHISH)
        self._clock = clock

    @property
    @override
    def source(self) -> SightingSource:
        return SightingSource.OPENPHISH

    @override
    def fetch_reported_urls(self) -> FeedSnapshot:
        body = self._downloader.download()
        return self._parser.parse(body, fetched_at=self._clock.now())
