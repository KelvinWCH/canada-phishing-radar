from datetime import date, timedelta
from typing import Final

import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import RateLimitedError, SourceUnavailableError
from phishing_radar.evidence.rdap_bootstrap import IANA_RDAP_BOOTSTRAP_URL
from phishing_radar.evidence.rdap_lookup import RATE_LIMIT_PAUSE_SECONDS, RdapLookup
from tests.examples.fixture_files import read_fixture
from tests.fakes.fake_clock import FakeClock
from tests.fakes.recording_http_client import RecordingHttpClient

NAME: Final = DomainName("examplebank-login.test")
OTHER_NAME_SAME_SERVER: Final = DomainName("examp1ebank.test")
NAME_ON_OTHER_SERVER: Final = DomainName("examplebank.example")
RDAP_URL: Final = "https://rdap.example.com/test/v1/domain/examplebank-login.test"
OTHER_RDAP_URL_SAME_SERVER: Final = "https://rdap.example.com/test/v1/domain/examp1ebank.test"
RDAP_URL_ON_OTHER_SERVER: Final = "https://rdap.example.net/example/domain/examplebank.example"


class Setup:
    """A lookup wired to a fake clock, a recording client and a sleep that moves the fake clock."""

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.http_client = RecordingHttpClient()
        self.slept_seconds: list[float] = []
        self.lookup = RdapLookup(self.http_client, self.clock, sleep=self._sleep)
        self.http_client.canned.add_response(IANA_RDAP_BOOTSTRAP_URL, read_fixture("rdap_bootstrap.json"))

    def _sleep(self, seconds: float) -> None:
        self.slept_seconds.append(seconds)
        self.clock.advance(seconds)

    def answer(self, url_text: str, fixture_name: str, *, status_code: int = 200) -> None:
        self.http_client.canned.add_response(url_text, read_fixture(fixture_name), status_code=status_code)

    def count_requests_to(self, url_text: str) -> int:
        return self.http_client.requested_url_texts().count(url_text)


@pytest.fixture
def setup() -> Setup:
    return Setup()


def test_find_registration_reads_the_registration_date_and_registrar(setup: Setup) -> None:
    setup.answer(RDAP_URL, "rdap_domain_examplebank-login.test.json")

    record = setup.lookup.find_registration(NAME)

    assert record is not None
    assert record.domain_name == NAME
    assert record.registered_on == date(2026, 12, 7)
    assert record.registrar_name == "Example Registrar, Inc."
    assert record.checked_at == setup.clock.now()


def test_find_registration_asks_for_rdap_json_and_caches_the_bootstrap_file(setup: Setup) -> None:
    setup.answer(RDAP_URL, "rdap_domain_examplebank-login.test.json")

    setup.lookup.find_registration(NAME)

    bootstrap_request, rdap_request = setup.http_client.requests
    assert bootstrap_request.url_text == IANA_RDAP_BOOTSTRAP_URL
    assert bootstrap_request.use_cache
    assert rdap_request.url_text == RDAP_URL
    assert rdap_request.headers == {"Accept": "application/rdap+json"}
    assert not rdap_request.use_cache


def test_find_registration_leaves_missing_facts_empty(setup: Setup) -> None:
    setup.answer(RDAP_URL_ON_OTHER_SERVER, "rdap_domain_minimal.json")

    record = setup.lookup.find_registration(NAME_ON_OTHER_SERVER)

    assert record is not None
    assert record.registered_on is None
    assert record.registrar_name is None


def test_find_registration_returns_none_when_the_registry_answers_404(setup: Setup) -> None:
    setup.http_client.canned.add_response(RDAP_URL, b'{"errorCode": 404}', status_code=404)

    assert setup.lookup.find_registration(NAME) is None


def test_find_registration_returns_none_without_a_request_when_the_tld_has_no_rdap_server(
    setup: Setup,
) -> None:
    assert setup.lookup.find_registration(DomainName("examplebank.invalid")) is None
    assert setup.http_client.requested_url_texts() == [IANA_RDAP_BOOTSTRAP_URL]


def test_find_registration_raises_rate_limited_on_429_and_pauses_that_server(setup: Setup) -> None:
    setup.http_client.canned.add_response(RDAP_URL, b"", status_code=429)
    setup.answer(OTHER_RDAP_URL_SAME_SERVER, "rdap_domain_minimal.json")
    setup.answer(RDAP_URL_ON_OTHER_SERVER, "rdap_domain_minimal.json")

    with pytest.raises(RateLimitedError):
        setup.lookup.find_registration(NAME)
    with pytest.raises(RateLimitedError):
        setup.lookup.find_registration(OTHER_NAME_SAME_SERVER)

    assert setup.count_requests_to(OTHER_RDAP_URL_SAME_SERVER) == 0
    assert setup.lookup.find_registration(NAME_ON_OTHER_SERVER) is not None
    setup.clock.advance(RATE_LIMIT_PAUSE_SECONDS)
    assert setup.lookup.find_registration(OTHER_NAME_SAME_SERVER) is not None


def test_find_registration_pauses_the_server_when_the_client_raises_rate_limited(setup: Setup) -> None:
    setup.http_client.canned.add_error(RDAP_URL, RateLimitedError("HTTP 429"))
    setup.answer(OTHER_RDAP_URL_SAME_SERVER, "rdap_domain_minimal.json")

    with pytest.raises(RateLimitedError):
        setup.lookup.find_registration(NAME)
    with pytest.raises(RateLimitedError):
        setup.lookup.find_registration(OTHER_NAME_SAME_SERVER)

    assert setup.count_requests_to(OTHER_RDAP_URL_SAME_SERVER) == 0


def test_find_registration_pauses_the_server_as_long_as_its_retry_after_asks(setup: Setup) -> None:
    setup.http_client.canned.add_error(RDAP_URL, RateLimitedError("HTTP 429", retry_after_seconds=3600))
    setup.answer(OTHER_RDAP_URL_SAME_SERVER, "rdap_domain_minimal.json")

    with pytest.raises(RateLimitedError):
        setup.lookup.find_registration(NAME)
    setup.clock.advance(20 * 60)
    with pytest.raises(RateLimitedError):
        setup.lookup.find_registration(OTHER_NAME_SAME_SERVER)

    assert setup.count_requests_to(OTHER_RDAP_URL_SAME_SERVER) == 0
    setup.clock.advance(40 * 60)
    assert setup.lookup.find_registration(OTHER_NAME_SAME_SERVER) is not None


def test_find_registration_pauses_the_server_for_at_most_a_day(setup: Setup) -> None:
    setup.http_client.canned.add_error(
        RDAP_URL, RateLimitedError("HTTP 429", retry_after_seconds=30 * 86_400)
    )
    setup.answer(OTHER_RDAP_URL_SAME_SERVER, "rdap_domain_minimal.json")

    with pytest.raises(RateLimitedError):
        setup.lookup.find_registration(NAME)
    setup.clock.advance(86_400)

    assert setup.lookup.find_registration(OTHER_NAME_SAME_SERVER) is not None


@pytest.mark.parametrize(
    ("status_code", "body"), [(500, b"oops"), (200, b"not json"), (200, b'{"events": 7}')]
)
def test_find_registration_raises_source_unavailable_on_errors_and_malformed_answers(
    setup: Setup, status_code: int, body: bytes
) -> None:
    setup.http_client.canned.add_response(RDAP_URL, body, status_code=status_code)

    with pytest.raises(SourceUnavailableError) as raised:
        setup.lookup.find_registration(NAME)

    assert not isinstance(raised.value, RateLimitedError)


def test_find_registration_waits_a_second_between_requests_to_the_same_server(setup: Setup) -> None:
    setup.answer(RDAP_URL, "rdap_domain_examplebank-login.test.json")
    setup.answer(OTHER_RDAP_URL_SAME_SERVER, "rdap_domain_minimal.json")
    setup.answer(RDAP_URL_ON_OTHER_SERVER, "rdap_domain_minimal.json")

    setup.lookup.find_registration(NAME)
    setup.lookup.find_registration(NAME_ON_OTHER_SERVER)
    assert setup.slept_seconds == []

    setup.clock.advance(0.25)
    setup.lookup.find_registration(OTHER_NAME_SAME_SERVER)
    assert setup.slept_seconds == [pytest.approx(0.75)]

    setup.clock.advance(1.5)
    setup.lookup.find_registration(NAME)
    assert len(setup.slept_seconds) == 1


def test_find_registration_downloads_the_bootstrap_file_again_after_a_day(setup: Setup) -> None:
    setup.answer(RDAP_URL, "rdap_domain_examplebank-login.test.json")

    setup.lookup.find_registration(NAME)
    setup.clock.advance(timedelta(hours=23).total_seconds())
    setup.lookup.find_registration(NAME)
    assert setup.count_requests_to(IANA_RDAP_BOOTSTRAP_URL) == 1

    setup.clock.advance(timedelta(hours=1).total_seconds())
    setup.lookup.find_registration(NAME)
    assert setup.count_requests_to(IANA_RDAP_BOOTSTRAP_URL) == 2


def test_find_registration_raises_when_the_first_bootstrap_download_fails() -> None:
    clock = FakeClock()
    http_client = RecordingHttpClient()
    http_client.canned.add_response(IANA_RDAP_BOOTSTRAP_URL, b"<html>maintenance</html>")
    lookup = RdapLookup(http_client, clock, sleep=clock.advance)

    with pytest.raises(SourceUnavailableError):
        lookup.find_registration(NAME)


def test_find_registration_keeps_the_old_bootstrap_when_a_refresh_fails(setup: Setup) -> None:
    setup.answer(RDAP_URL, "rdap_domain_examplebank-login.test.json")
    setup.lookup.find_registration(NAME)
    setup.http_client.canned.add_error(IANA_RDAP_BOOTSTRAP_URL, SourceUnavailableError("timed out"))
    setup.clock.advance(timedelta(days=1, seconds=1).total_seconds())

    assert setup.lookup.find_registration(NAME) is not None
    setup.clock.advance(timedelta(minutes=30).total_seconds())
    assert setup.lookup.find_registration(NAME) is not None
    assert setup.count_requests_to(IANA_RDAP_BOOTSTRAP_URL) == 2


@pytest.mark.parametrize(
    ("event_date", "expected"),
    [
        ("2026-12-07T23:30:00-05:00", date(2026, 12, 8)),
        ("2026-12-07T23:30:00", date(2026, 12, 7)),
        ("2026-12-07T18:22:05.123+0000", date(2026, 12, 7)),
        ("sometime last week", None),
        ("0001-01-01T00:00:00+05:00", None),
    ],
)
def test_find_registration_reads_registration_dates_in_utc(
    setup: Setup, event_date: str, expected: date | None
) -> None:
    body = f'{{"events": [{{"eventAction": "registration", "eventDate": "{event_date}"}}]}}'
    setup.http_client.canned.add_response(RDAP_URL, body.encode())

    record = setup.lookup.find_registration(NAME)

    assert record is not None
    assert record.registered_on == expected


def test_find_registration_takes_the_earliest_registration_event(setup: Setup) -> None:
    body = (
        b'{"events": [{"eventAction": "registration", "eventDate": "2026-11-30T00:00:00Z"},'
        b' {"eventAction": "Registration", "eventDate": "2026-11-02T00:00:00Z"}]}'
    )
    setup.http_client.canned.add_response(RDAP_URL, body)

    record = setup.lookup.find_registration(NAME)

    assert record is not None
    assert record.registered_on == date(2026, 11, 2)


def test_find_registration_cleans_and_shortens_registrar_names(setup: Setup) -> None:
    long_name = "Example\\u202e Registrar\\n " + "x" * 300
    body = (
        '{"entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "'
        + long_name
        + '"]]]}]}'
    )
    setup.http_client.canned.add_response(RDAP_URL, body.encode())

    record = setup.lookup.find_registration(NAME)

    assert record is not None
    assert record.registrar_name is not None
    assert record.registrar_name.startswith("Example Registrar x")
    assert len(record.registrar_name) == 200


@pytest.mark.parametrize(
    "vcard_json",
    [
        '["vcard"]',
        '["vcard", "fn"]',
        '["not-a-vcard", [["fn", {}, "text", "Example Registrar"]]]',
        '["vcard", [["fn", {}, "text", 42]]]',
        '["vcard", [["fn", {}, "text"]]]',
        '["vcard", [["fn", {}, "text", "   "]]]',
    ],
)
def test_find_registration_ignores_malformed_contact_cards(setup: Setup, vcard_json: str) -> None:
    body = '{"entities": [{"roles": ["registrar"], "vcardArray": ' + vcard_json + "}]}"
    setup.http_client.canned.add_response(RDAP_URL, body.encode())

    record = setup.lookup.find_registration(NAME)

    assert record is not None
    assert record.registrar_name is None
