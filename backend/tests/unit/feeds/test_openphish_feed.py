import pytest

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.openphish_feed import OPENPHISH_FEED_URL, OpenPhishFeed
from tests.examples.recorded_fixtures import read_fixture
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_http_client import FakeHttpClient

FEED_URL_TEXT = "https://openphish.com/feed.txt"


def test_feed_url_is_the_community_feed() -> None:
    assert str(OPENPHISH_FEED_URL) == FEED_URL_TEXT


def test_fetch_parses_the_recorded_feed() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, read_fixture("openphish_feed.txt"))
    feed = OpenPhishFeed(http_client=http_client, clock=FakeClock())

    snapshot = feed.fetch_reported_urls()

    assert feed.source is SightingSource.OPENPHISH
    assert [str(reported_url.url) for reported_url in snapshot.reported_urls] == [
        "https://examplebank-alerts.test/secure/login/",
        "https://www.northwind-payments.test.verify-session.test/",
        "http://maple-trust.example.com/idp/",
        "https://xn--exmplebank-r5a.test/login",
        "http://[2001:db8::7]/examplebank/",
    ]
    assert snapshot.skipped_line_count == 1
    assert {reported_url.source for reported_url in snapshot.reported_urls} == {SightingSource.OPENPHISH}


def test_internationalized_host_keeps_its_punycode_form() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, read_fixture("openphish_feed.txt"))

    snapshot = OpenPhishFeed(http_client=http_client, clock=FakeClock()).fetch_reported_urls()

    domain_names = [reported_url.url.domain_name for reported_url in snapshot.reported_urls]
    assert DomainName("xn--exmplebank-r5a.test") in domain_names
    assert Url.parse("http://[2001:db8::7]/examplebank/").domain_name is None


def test_missing_feed_raises_source_unavailable() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, b"", status_code=404)

    with pytest.raises(SourceUnavailableError):
        OpenPhishFeed(http_client=http_client, clock=FakeClock()).fetch_reported_urls()
