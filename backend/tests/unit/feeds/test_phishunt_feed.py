import pytest

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.errors import RateLimitedError, SourceUnavailableError
from phishing_radar.feeds.phishunt_feed import PHISHUNT_FEED_URL, PhishuntFeed
from tests.examples.recorded_fixtures import read_fixture
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_http_client import FakeHttpClient

FEED_URL_TEXT = "https://phishunt.io/feed.txt"


def test_feed_url_is_phishunts_public_feed() -> None:
    assert str(PHISHUNT_FEED_URL) == FEED_URL_TEXT


def test_fetch_parses_the_recorded_feed() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, read_fixture("phishunt_feed.txt"), content_type="text/plain")
    clock = FakeClock()
    feed = PhishuntFeed(http_client=http_client, clock=clock)

    snapshot = feed.fetch_reported_urls()

    assert feed.source is SightingSource.PHISHUNT
    assert snapshot.source is SightingSource.PHISHUNT
    assert snapshot.fetched_at == clock.now()
    assert [str(reported_url.url) for reported_url in snapshot.reported_urls] == [
        "https://login.examplebank-secure.test/signin",
        "https://examplebank.verify-account.test/",
        "http://203.0.113.7/examplebank/login.php",
        "https://northwind-payments.test/auth?session=abc123",
        "https://maple-trust-online.test/cdn-cgi/",
        "https://secure-maple-trust.test:8443/account/verify",
    ]
    assert snapshot.skipped_line_count == 1
    assert all(reported_url.seen_at == clock.now() for reported_url in snapshot.reported_urls)
    assert all(reported_url.reported_at is None for reported_url in snapshot.reported_urls)
    assert http_client.requested_urls == [FEED_URL_TEXT]


def test_missing_feed_raises_source_unavailable() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, b"", status_code=404)

    with pytest.raises(SourceUnavailableError):
        PhishuntFeed(http_client=http_client, clock=FakeClock()).fetch_reported_urls()


def test_rate_limiting_reaches_the_caller() -> None:
    http_client = FakeHttpClient()
    http_client.add_error(FEED_URL_TEXT, RateLimitedError("slow down"))

    with pytest.raises(RateLimitedError):
        PhishuntFeed(http_client=http_client, clock=FakeClock()).fetch_reported_urls()


def test_feed_over_the_size_cap_is_refused() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, read_fixture("phishunt_feed.txt"))

    with pytest.raises(SourceUnavailableError):
        PhishuntFeed(http_client=http_client, clock=FakeClock(), max_bytes=100).fetch_reported_urls()
