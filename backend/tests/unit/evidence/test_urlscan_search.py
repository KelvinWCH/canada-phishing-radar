import ipaddress
from datetime import UTC, datetime
from typing import Final

import pytest

from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.urlscan_search import RATE_LIMIT_PAUSE_SECONDS, UrlscanSearch
from tests.examples.fixture_files import read_fixture
from tests.fakes.fake_clock import FakeClock
from tests.fakes.recording_http_client import RecordingHttpClient

NAME: Final = DomainName("examplebank-login.test")
CANDIDATE_ID: Final = candidate_id_for(NAME)
SEARCH_URL: Final = "https://urlscan.io/api/v1/search/?q=domain:examplebank-login.test&size=1"
OTHER_NAME: Final = DomainName("examp1ebank.test")
OTHER_SEARCH_URL: Final = "https://urlscan.io/api/v1/search/?q=domain:examp1ebank.test&size=1"
SCANNED_AT: Final = datetime(2026, 12, 8, 21, 14, 3, 512000, tzinfo=UTC)


class Setup:
    """A search wired to a fake clock and a recording client."""

    def __init__(self, *, max_searches_per_hour: int = 80) -> None:
        self.clock = FakeClock()
        self.http_client = RecordingHttpClient()
        self.search = UrlscanSearch(self.http_client, self.clock, max_searches_per_hour=max_searches_per_hour)

    def answer(self, url_text: str, fixture_name: str) -> None:
        self.http_client.canned.add_response(url_text, read_fixture(fixture_name))


def _search_body(task_json: str, page_json: str) -> bytes:
    return f'{{"results": [{{"task": {task_json}, "page": {page_json}}}]}}'.encode()


TASK_JSON: Final = (
    '{"uuid": "0b9e6f43-7a51-4c2e-9d3a-2f6f0f1e8a11", "time": "2026-12-08T21:14:03Z",'
    ' "domain": "examplebank-login.test"}'
)


def test_find_page_scan_reads_page_and_hosting_facts_from_the_newest_scan() -> None:
    setup = Setup()
    setup.answer(SEARCH_URL, "urlscan_search_examplebank-login.test.json")

    evidence = setup.search.find_page_scan(CANDIDATE_ID, NAME)

    assert evidence is not None
    assert evidence.candidate_id == CANDIDATE_ID
    page = evidence.page
    assert page is not None
    assert page.title == "Example Bank | Sign In"
    assert page.final_url == Url.parse("https://examplebank-login.test/secure/login.php")
    assert page.captured_at == SCANNED_AT
    assert page.urlscan_result_url == Url.parse(
        "https://urlscan.io/result/0b9e6f43-7a51-4c2e-9d3a-2f6f0f1e8a11/"
    )
    assert page.capture_id is None
    assert page.has_login_form is None
    hosting = evidence.hosting
    assert hosting is not None
    assert hosting.ip == ipaddress.ip_address("203.0.113.45")
    assert hosting.asn == 64500
    assert hosting.asn_name == "EXAMPLE-HOSTING-AS, CA"
    assert hosting.country_code == "CA"
    assert hosting.checked_at == SCANNED_AT


def test_find_page_scan_only_searches_existing_results_without_an_api_key() -> None:
    setup = Setup()
    setup.answer(SEARCH_URL, "urlscan_search_examplebank-login.test.json")

    setup.search.find_page_scan(CANDIDATE_ID, NAME)

    (request,) = setup.http_client.requests
    assert request.url_text == SEARCH_URL
    assert request.headers == {"Accept": "application/json"}
    assert not any("api-key" in header.lower() for header in request.headers)


def test_find_page_scan_returns_none_when_there_are_no_scans() -> None:
    setup = Setup()
    setup.answer(SEARCH_URL, "urlscan_search_empty.json")

    assert setup.search.find_page_scan(CANDIDATE_ID, NAME) is None


def test_find_page_scan_keeps_the_page_but_not_the_hosting_after_a_redirect_elsewhere() -> None:
    setup = Setup()
    setup.answer(SEARCH_URL, "urlscan_search_redirected.json")

    evidence = setup.search.find_page_scan(CANDIDATE_ID, NAME)

    assert evidence is not None
    assert evidence.page is not None
    assert evidence.page.title == "Example Bank - Personal Banking"
    assert evidence.page.final_url == Url.parse("https://www.example.com/personal/")
    assert evidence.hosting is None


def test_find_page_scan_ignores_scans_of_other_sites_that_only_loaded_the_name() -> None:
    setup = Setup()
    setup.answer(SEARCH_URL, "urlscan_search_unrelated.json")

    assert setup.search.find_page_scan(CANDIDATE_ID, NAME) is None


def test_find_page_scan_raises_rate_limited_without_a_request_once_the_hourly_budget_is_spent() -> None:
    setup = Setup(max_searches_per_hour=2)
    setup.answer(SEARCH_URL, "urlscan_search_empty.json")
    setup.answer(OTHER_SEARCH_URL, "urlscan_search_empty.json")

    setup.search.find_page_scan(CANDIDATE_ID, NAME)
    setup.clock.advance(60)
    setup.search.find_page_scan(candidate_id_for(OTHER_NAME), OTHER_NAME)
    with pytest.raises(RateLimitedError):
        setup.search.find_page_scan(CANDIDATE_ID, NAME)

    assert len(setup.http_client.requests) == 2
    setup.clock.advance(3540)
    setup.search.find_page_scan(CANDIDATE_ID, NAME)
    assert len(setup.http_client.requests) == 3


def test_find_page_scan_pauses_for_an_hour_after_http_429() -> None:
    setup = Setup()
    setup.http_client.canned.add_response(SEARCH_URL, b"", status_code=429)
    setup.answer(OTHER_SEARCH_URL, "urlscan_search_empty.json")

    with pytest.raises(RateLimitedError):
        setup.search.find_page_scan(CANDIDATE_ID, NAME)
    with pytest.raises(RateLimitedError):
        setup.search.find_page_scan(candidate_id_for(OTHER_NAME), OTHER_NAME)

    assert setup.http_client.requested_url_texts() == [SEARCH_URL]
    setup.clock.advance(RATE_LIMIT_PAUSE_SECONDS)
    assert setup.search.find_page_scan(candidate_id_for(OTHER_NAME), OTHER_NAME) is None


def test_find_page_scan_pauses_when_the_client_raises_rate_limited() -> None:
    setup = Setup()
    setup.http_client.canned.add_error(SEARCH_URL, RateLimitedError("HTTP 429"))

    with pytest.raises(RateLimitedError):
        setup.search.find_page_scan(CANDIDATE_ID, NAME)
    with pytest.raises(RateLimitedError):
        setup.search.find_page_scan(CANDIDATE_ID, NAME)

    assert len(setup.http_client.requests) == 1


def test_find_page_scan_pauses_as_long_as_the_retry_after_asks() -> None:
    setup = Setup()
    setup.http_client.canned.add_error(SEARCH_URL, RateLimitedError("HTTP 429", retry_after_seconds=6 * 3600))
    setup.answer(OTHER_SEARCH_URL, "urlscan_search_empty.json")

    with pytest.raises(RateLimitedError):
        setup.search.find_page_scan(CANDIDATE_ID, NAME)
    setup.clock.advance(5 * 3600)
    with pytest.raises(RateLimitedError):
        setup.search.find_page_scan(candidate_id_for(OTHER_NAME), OTHER_NAME)

    assert setup.http_client.requested_url_texts() == [SEARCH_URL]
    setup.clock.advance(3600)
    assert setup.search.find_page_scan(candidate_id_for(OTHER_NAME), OTHER_NAME) is None


@pytest.mark.parametrize(
    ("status_code", "body"),
    [
        (500, b"oops"),
        (200, b"<html>maintenance</html>"),
        (200, b'{"total": 0}'),
        (
            200,
            _search_body(
                TASK_JSON.replace("0b9e6f43-7a51-4c2e-9d3a-2f6f0f1e8a11", "../../api/v1/user"), "{}"
            ),
        ),
        (200, _search_body(TASK_JSON.replace("2026-12-08T21:14:03Z", "yesterday"), "{}")),
    ],
)
def test_find_page_scan_raises_source_unavailable_on_errors_and_unusable_answers(
    status_code: int, body: bytes
) -> None:
    setup = Setup()
    setup.http_client.canned.add_response(SEARCH_URL, body, status_code=status_code)

    with pytest.raises(SourceUnavailableError) as raised:
        setup.search.find_page_scan(CANDIDATE_ID, NAME)

    assert not isinstance(raised.value, RateLimitedError)


@pytest.mark.parametrize(
    ("asn_text", "expected"),
    [
        ("AS64500", 64500),
        ("as64501", 64501),
        ("", None),
        ("AS0", None),
        ("AS99999999999", None),
        ("64500", None),
    ],
)
def test_find_page_scan_reads_asn_text(asn_text: str, expected: int | None) -> None:
    setup = Setup()
    page_json = (
        f'{{"domain": "examplebank-login.test", "ip": "2001:db8::7", "asn": "{asn_text}",'
        ' "country": "ca", "asnname": "  "}'
    )
    setup.http_client.canned.add_response(SEARCH_URL, _search_body(TASK_JSON, page_json))

    evidence = setup.search.find_page_scan(CANDIDATE_ID, NAME)

    assert evidence is not None
    assert evidence.hosting is not None
    assert evidence.hosting.asn == expected
    assert evidence.hosting.ip == ipaddress.ip_address("2001:db8::7")
    assert evidence.hosting.country_code == "CA"
    assert evidence.hosting.asn_name is None


def test_find_page_scan_leaves_out_hosting_when_the_scan_recorded_none() -> None:
    setup = Setup()
    page_json = (
        '{"domain": "examplebank-login.test", "ip": "not-an-ip", "country": "Canada", "title": "\\u200b"}'
    )
    setup.http_client.canned.add_response(SEARCH_URL, _search_body(TASK_JSON, page_json))

    evidence = setup.search.find_page_scan(CANDIDATE_ID, NAME)

    assert evidence is not None
    assert evidence.hosting is None
    assert evidence.page is not None
    assert evidence.page.title is None
    assert evidence.page.final_url is None


def test_find_page_scan_accepts_scans_of_a_subdomain_of_the_name() -> None:
    setup = Setup()
    page_json = (
        '{"domain": "www.examplebank-login.test", "url": "https://www.examplebank-login.test/",'
        ' "ip": "192.0.2.9"}'
    )
    task_json = '{"uuid": "0b9e6f43-7a51-4c2e-9d3a-2f6f0f1e8a11", "time": "2026-12-08T21:14:03Z"}'
    setup.http_client.canned.add_response(SEARCH_URL, _search_body(task_json, page_json))

    evidence = setup.search.find_page_scan(CANDIDATE_ID, NAME)

    assert evidence is not None
    assert evidence.hosting is not None
    assert evidence.hosting.ip == ipaddress.ip_address("192.0.2.9")
