from datetime import timedelta

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.site.reported_url_index import ReportedUrlIndex
from tests.examples.site_snapshot_examples import (
    FEED_LOGIN_URL,
    FEED_NAME,
    FEED_VERIFY_URL,
    NOW,
    REPORTED_URLS,
    TODAY,
)

INDEX = ReportedUrlIndex(REPORTED_URLS)


def test_a_url_reported_by_two_feeds_counts_once() -> None:
    assert INDEX.count_for(FEED_NAME) == 2
    assert INDEX.count_since(NOW - timedelta(days=3)) == 3
    assert INDEX.count_on(TODAY - timedelta(days=2)) == 1


def test_names_match_exactly() -> None:
    assert INDEX.count_for(DomainName("www.polarpay-verify.example.com")) == 0
    assert INDEX.count_for(DomainName("example.com")) == 0
    assert INDEX.find_newest_for(DomainName("example.com"), 3) == []


def test_newest_urls_come_first_up_to_the_limit() -> None:
    assert INDEX.find_newest_for(FEED_NAME, 3) == [FEED_LOGIN_URL, FEED_VERIFY_URL]
    assert INDEX.find_newest_for(FEED_NAME, 1) == [FEED_LOGIN_URL]


def test_a_url_on_a_bare_ip_address_counts_by_day_but_names_no_domain() -> None:
    index = ReportedUrlIndex(
        [ReportedUrl(url=Url.parse("http://198.51.100.20/x"), source=SightingSource.PHISHUNT, seen_at=NOW)]
    )

    assert index.count_on(TODAY) == 1
    assert index.count_since(NOW) == 1
    assert index.count_on(TODAY - timedelta(days=1)) == 0
