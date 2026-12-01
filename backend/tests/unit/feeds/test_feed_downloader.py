import pytest

from phishing_radar.common.models.errors import ConfigurationError, RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.feed_downloader import FeedDownloader
from tests.fakes.fake_http_client import FakeHttpClient

FEED_URL_TEXT = "https://feeds.example.com/feed.txt"


def _downloader(http_client: FakeHttpClient, max_bytes: int = 1000) -> FeedDownloader:
    return FeedDownloader(http_client=http_client, feed_url=Url.parse(FEED_URL_TEXT), max_bytes=max_bytes)


def test_download_returns_the_feed_body() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, b"https://login.example.test/\n")

    assert _downloader(http_client).download() == b"https://login.example.test/\n"
    assert http_client.requested_urls == [FEED_URL_TEXT]


def test_download_accepts_an_unchanged_cached_copy() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, b"cached", status_code=304)

    assert _downloader(http_client).download() == b"cached"


def test_missing_feed_is_unavailable() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, b"not here", status_code=404)

    with pytest.raises(SourceUnavailableError, match="HTTP 404"):
        _downloader(http_client).download()


def test_download_errors_keep_their_type() -> None:
    http_client = FakeHttpClient()
    http_client.add_error(FEED_URL_TEXT, RateLimitedError("slow down"))

    with pytest.raises(RateLimitedError):
        _downloader(http_client).download()


def test_body_over_the_size_cap_is_refused() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, b"x" * 11)

    with pytest.raises(SourceUnavailableError):
        _downloader(http_client, max_bytes=10).download()


def test_size_cap_must_be_positive() -> None:
    with pytest.raises(ConfigurationError):
        _downloader(FakeHttpClient(), max_bytes=0)
