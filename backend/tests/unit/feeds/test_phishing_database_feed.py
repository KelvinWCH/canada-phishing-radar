import pytest

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.feeds.phishing_database_feed import PHISHING_DATABASE_FEED_URL, PhishingDatabaseFeed
from tests.examples.recorded_fixtures import read_fixture
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_http_client import FakeHttpClient

FEED_URL_TEXT = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt"


def test_feed_url_is_the_new_today_list() -> None:
    assert str(PHISHING_DATABASE_FEED_URL) == FEED_URL_TEXT


def test_fetch_parses_urls_bare_hosts_and_comments() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, read_fixture("phishing_database_links_new_today.txt"))
    feed = PhishingDatabaseFeed(http_client=http_client, clock=FakeClock())

    snapshot = feed.fetch_reported_urls()

    assert feed.source is SightingSource.PHISHING_DATABASE
    assert [str(reported_url.url) for reported_url in snapshot.reported_urls] == [
        "https://examplebank-secure-login.test/",
        "http://login-examplebank.test/index.html",
        "http://northwind-payments-verify.test/",
        "http://maple-trust-help.test/support",
    ]
    assert snapshot.skipped_line_count == 1


def test_unavailable_feed_raises_source_unavailable() -> None:
    http_client = FakeHttpClient()
    http_client.add_error(FEED_URL_TEXT, SourceUnavailableError("down"))

    with pytest.raises(SourceUnavailableError):
        PhishingDatabaseFeed(http_client=http_client, clock=FakeClock()).fetch_reported_urls()
