import csv
from datetime import UTC, datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.models.reported_url import (
    MAX_REPORTED_URL_LENGTH,
    MAX_TARGET_TEXT_LENGTH,
    FeedSnapshot,
    ReportedUrl,
)
from phishing_radar.feeds.phishtank_feed import PHISHTANK_FEED_URL, PhishTankFeed
from tests.examples.recorded_fixtures import read_fixture
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_http_client import FakeHttpClient

FEED_URL_TEXT = "https://data.phishtank.com/data/online-valid.csv"
HEADER = "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
DETAIL_URL = "https://phishtank.example.com/phish_detail.php?phish_id=1"
_ROW_TEXT = st.text(alphabet=st.characters(codec="utf-8", blacklist_characters="\n\r"), max_size=120)


def _fetch(body: bytes, clock: FakeClock | None = None) -> FeedSnapshot:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, body, content_type="text/csv")
    return PhishTankFeed(http_client=http_client, clock=clock or FakeClock()).fetch_reported_urls()


def _row(url_text: str, *, submission_time: str = "2026-12-08T10:00:00+00:00", target: str = "Other") -> str:
    return f"1,{url_text},{DETAIL_URL},{submission_time},yes,{submission_time},yes,{target}\n"


def test_feed_url_is_the_online_valid_list() -> None:
    assert str(PHISHTANK_FEED_URL) == FEED_URL_TEXT


def test_fetch_parses_the_recorded_csv() -> None:
    clock = FakeClock()

    snapshot = _fetch(read_fixture("phishtank_online_valid.csv"), clock)

    seen_at = clock.now()
    assert snapshot == FeedSnapshot(
        source=SightingSource.PHISHTANK,
        fetched_at=seen_at,
        reported_urls=(
            ReportedUrl(
                url=Url.parse("https://login.examplebank-secure.test/signin"),
                source=SightingSource.PHISHTANK,
                seen_at=seen_at,
                reported_at=datetime(2026, 12, 8, 21, 17, 44, tzinfo=UTC),
                target_text="Example Bank",
            ),
            ReportedUrl(
                url=Url.parse("http://northwind-payments.test/verify"),
                source=SightingSource.PHISHTANK,
                seen_at=seen_at,
                reported_at=datetime(2026, 12, 9, 1, 5, tzinfo=UTC),
            ),
            ReportedUrl(
                url=Url.parse("https://maple-trust.example.com/login?next=a,b"),
                source=SightingSource.PHISHTANK,
                seen_at=seen_at,
                reported_at=datetime(2026, 12, 7, 9, 0, tzinfo=UTC),
                target_text="Maple Trust Company",
            ),
            ReportedUrl(
                url=Url.parse("https://no-offset.example.test/"),
                source=SightingSource.PHISHTANK,
                seen_at=seen_at,
            ),
        ),
        skipped_line_count=2,
    )


def test_a_row_whose_url_is_longer_than_the_limit_is_skipped() -> None:
    long_url = "https://login-examplebank.test/" + "a" * MAX_REPORTED_URL_LENGTH

    snapshot = _fetch((HEADER + _row(long_url) + _row("https://b.example.test/")).encode())

    assert [str(reported_url.url) for reported_url in snapshot.reported_urls] == ["https://b.example.test/"]
    assert snapshot.skipped_line_count == 1


def test_reported_times_are_converted_to_utc() -> None:
    snapshot = _fetch(
        (HEADER + _row("https://a.example.test/", submission_time="2026-12-08T20:05:00-05:00")).encode()
    )

    (reported_url,) = snapshot.reported_urls
    reported_at = reported_url.reported_at
    assert reported_at == datetime(2026, 12, 9, 1, 5, tzinfo=UTC)
    assert reported_at is not None
    assert reported_at.tzinfo is UTC


def test_long_target_names_are_shortened_and_whitespace_is_tidied() -> None:
    body = HEADER + _row("https://a.example.test/", target=f'"  Example   Bank {"x" * 200}"')

    (reported_url,) = _fetch(body.encode()).reported_urls

    assert reported_url.target_text is not None
    assert reported_url.target_text.startswith("Example Bank x")
    assert len(reported_url.target_text) == MAX_TARGET_TEXT_LENGTH


def test_hidden_and_bidirectional_characters_are_cleaned_from_target_names() -> None:
    target = "Example\N{RIGHT-TO-LEFT OVERRIDE}Bank\N{ZERO WIDTH SPACE}Trust"
    body = (
        HEADER
        + _row("https://a.example.test/", target=target)
        + _row("https://b.example.test/", target="\u200b")
    )

    first, second = _fetch(body.encode()).reported_urls

    assert first.target_text == "Example Bank Trust"
    assert second.target_text is None


def test_columns_are_found_by_name_in_any_order() -> None:
    body = "TARGET, Url ,submission_time\nExample Bank,https://a.example.test/,2026-12-08T10:00:00Z\n"

    (reported_url,) = _fetch(body.encode()).reported_urls

    assert reported_url.url == Url.parse("https://a.example.test/")
    assert reported_url.target_text == "Example Bank"
    assert reported_url.reported_at == datetime(2026, 12, 8, 10, 0, tzinfo=UTC)


def test_a_field_too_large_for_the_csv_reader_skips_only_its_row() -> None:
    huge_url = "https://a.example.test/" + "x" * (csv.field_size_limit() + 10)
    body = HEADER + _row(huge_url) + _row("https://b.example.test/")

    snapshot = _fetch(body.encode())

    assert [str(reported_url.url) for reported_url in snapshot.reported_urls] == ["https://b.example.test/"]
    assert snapshot.skipped_line_count == 1


def test_body_without_the_expected_columns_is_not_the_feed() -> None:
    with pytest.raises(SourceUnavailableError, match="missing columns"):
        _fetch(b"<html><body>Too many requests</body></html>\n")


def test_empty_body_is_not_the_feed() -> None:
    with pytest.raises(SourceUnavailableError, match="no CSV header"):
        _fetch(b"")


@given(rows=st.lists(_ROW_TEXT, max_size=20))
def test_any_rows_after_a_valid_header_parse_without_raising(rows: list[str]) -> None:
    snapshot = _fetch((HEADER + "\n".join(rows)).encode("utf-8"))

    assert len(snapshot.reported_urls) + snapshot.skipped_line_count <= len(rows)
    assert all(reported_url.source is SightingSource.PHISHTANK for reported_url in snapshot.reported_urls)
