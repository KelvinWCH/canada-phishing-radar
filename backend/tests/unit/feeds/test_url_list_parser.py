from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.models.reported_url import MAX_REPORTED_URL_LENGTH
from phishing_radar.feeds.url_list_parser import UrlListParser

FETCHED_AT = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
PARSER = UrlListParser(SightingSource.PHISHING_DATABASE)

_LABELS = st.from_regex(r"[a-z]([a-z0-9-]{0,12}[a-z0-9])?", fullmatch=True).filter(
    lambda label: not label.startswith("xn--")
)
_HOSTS = st.builds(lambda first, second: f"{first}.{second}.test", _LABELS, _LABELS)
_LINES = st.text(alphabet=st.characters(codec="utf-8", blacklist_characters="\n"), max_size=80)


def _url_texts(body: bytes) -> list[str]:
    return [str(reported_url.url) for reported_url in PARSER.parse(body, fetched_at=FETCHED_AT).reported_urls]


def test_parse_reads_urls_and_bare_hosts_and_skips_bad_lines() -> None:
    body = b"https://login.example.test/a\nlogin-help.example.test\nnot a url\nhttps://bad host.test/\n"

    snapshot = PARSER.parse(body, fetched_at=FETCHED_AT)

    assert [str(reported_url.url) for reported_url in snapshot.reported_urls] == [
        "https://login.example.test/a",
        "http://login-help.example.test/",
    ]
    assert snapshot.skipped_line_count == 2
    assert snapshot.source is SightingSource.PHISHING_DATABASE
    assert snapshot.fetched_at == FETCHED_AT
    assert {reported_url.seen_at for reported_url in snapshot.reported_urls} == {FETCHED_AT}


def test_a_line_longer_than_the_url_limit_is_skipped() -> None:
    longest_url = "https://login.example.test/" + "a" * (MAX_REPORTED_URL_LENGTH - 27)
    long_url = "https://login-examplebank.test/" + "a" * 100_000
    body = f"{longest_url}\n{long_url}\nhttps://b.example.test/\n".encode()

    snapshot = PARSER.parse(body, fetched_at=FETCHED_AT)

    assert [str(reported_url.url) for reported_url in snapshot.reported_urls] == [
        longest_url,
        "https://b.example.test/",
    ]
    assert snapshot.skipped_line_count == 1


def test_blank_and_comment_lines_are_not_counted_as_bad() -> None:
    snapshot = PARSER.parse(
        b"# header\n\n   \n\t# indented comment\nhttps://a.example.test/\n", fetched_at=FETCHED_AT
    )

    assert len(snapshot.reported_urls) == 1
    assert snapshot.skipped_line_count == 0


def test_windows_line_endings_and_a_byte_order_mark_are_handled() -> None:
    body = "﻿https://a.example.test/\r\nhttps://b.example.test/\r\n".encode()

    assert _url_texts(body) == ["https://a.example.test/", "https://b.example.test/"]


def test_line_with_bytes_that_are_not_utf8_is_skipped_alone() -> None:
    snapshot = PARSER.parse(
        b"https://a.example.test/\nhttps://b\xff\xfe.example.test/\n", fetched_at=FETCHED_AT
    )

    assert [str(reported_url.url) for reported_url in snapshot.reported_urls] == ["https://a.example.test/"]
    assert snapshot.skipped_line_count == 1


def test_repeated_urls_are_kept_once() -> None:
    body = b"https://A.example.test/x\nhttps://a.example.test/x\nhttps://a.example.test/x#fragment\n"

    assert _url_texts(body) == ["https://a.example.test/x"]


@given(lines=st.lists(_LINES, max_size=30))
def test_parse_never_raises_and_accounts_for_every_line(lines: list[str]) -> None:
    snapshot = PARSER.parse("\n".join(lines).encode("utf-8"), fetched_at=FETCHED_AT)

    content_lines = [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]
    urls = [reported_url.url for reported_url in snapshot.reported_urls]
    assert len(set(urls)) == len(urls)
    assert len(urls) + snapshot.skipped_line_count <= len(content_lines)


@given(
    hosts=st.lists(_HOSTS, min_size=1, max_size=10),
    junk=st.lists(st.sampled_from(["::", "a b", "ftp://x.test/"])),
)
def test_every_valid_line_is_reported_and_every_junk_line_is_skipped(
    hosts: list[str], junk: list[str]
) -> None:
    lines = [f"https://{host}/login" for host in hosts] + junk

    snapshot = PARSER.parse("\n".join(lines).encode("utf-8"), fetched_at=FETCHED_AT)

    assert {reported_url.url for reported_url in snapshot.reported_urls} == {
        Url.parse(f"https://{host}/login") for host in hosts
    }
    assert snapshot.skipped_line_count == len(junk)
