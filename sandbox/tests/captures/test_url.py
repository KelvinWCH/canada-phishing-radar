import contextlib
import ipaddress
from urllib.parse import urlsplit

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_errors import InvalidUrlError
from captures.request_policy import HostName
from captures.url import MAX_URL_LENGTH, Url, shorten_final_url


def test_parse_keeps_the_text_exactly_as_written() -> None:
    url = Url.parse("https://Login.Example.test/Path?q=1#top")

    assert url.text == "https://Login.Example.test/Path?q=1#top"
    assert str(url) == url.text
    assert url.host == HostName("login.example.test")


def test_host_of_an_ip_literal_is_an_address() -> None:
    assert Url.parse("http://0x7f.1:8080/").host == ipaddress.IPv4Address("127.0.0.1")


def test_defanged_form_cannot_be_clicked() -> None:
    assert Url.parse("https://login.example.test/a.b").defanged() == "hxxps://login[.]example[.]test/a[.]b"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "ftp://files.example.test/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https:///no-host",
        "https://login.example.test:0/",
        "https://login.example.test:99999/",
        "https://login.example.test/ space",
        "https://login.example.test\\@evil.example.test/",
        "https://login.example.test/\t",
        "https://login.example.test/\x00",
        "https://login.example.test/\x85",
        "https://exa mple.test/",
        "https://[fe80::1%25eth0]/",
        "https://" + "a" * MAX_URL_LENGTH + ".test/",
    ],
)
def test_parse_refuses_text_that_is_not_a_plain_web_address(text: str) -> None:
    with pytest.raises(InvalidUrlError):
        Url.parse(text)


@given(st.text(max_size=200))
def test_parse_either_accepts_or_raises_invalid_url_error(text: str) -> None:
    with contextlib.suppress(InvalidUrlError):
        Url.parse(text)


def test_url_limit_matches_what_the_pipeline_and_the_batch_queue() -> None:
    longest = "https://login.example.test/" + "a" * (MAX_URL_LENGTH - len("https://login.example.test/"))

    assert MAX_URL_LENGTH == 2000
    assert Url.parse(longest).text == longest
    with pytest.raises(InvalidUrlError):
        Url.parse(longest + "a")


def test_shorten_final_url_keeps_a_url_that_fits() -> None:
    url = "https://login.example.test/signin?next=%2Faccount#top"

    assert shorten_final_url(url) == url


def test_shorten_final_url_drops_the_query_and_fragment_of_a_url_that_is_too_long() -> None:
    url = "https://login.example.test/signin?token=" + "a" * MAX_URL_LENGTH + "#" + "b" * 50

    assert shorten_final_url(url) == "https://login.example.test/signin"


def test_shorten_final_url_keeps_only_the_origin_when_the_path_is_too_long() -> None:
    url = "http://login.example.test:8080/" + "a" * MAX_URL_LENGTH + "?q=1"

    assert shorten_final_url(url) == "http://login.example.test:8080/"


def test_shorten_final_url_never_cuts_the_host() -> None:
    url = "https://" + "a" * MAX_URL_LENGTH + ".example.test/signin"

    assert shorten_final_url(url) is None


@pytest.mark.parametrize(
    "text",
    [
        "",
        "about:blank",
        "chrome-error://chromewebdata/",
        "data:text/html,<p>page</p>",
        "file:///etc/passwd",
        "blob:https://login.example.test/0f8a",
        "https:///no-host",
        "http://[::1",
        "https://login.example.test/caf\N{LATIN SMALL LETTER E WITH ACUTE}",
    ],
)
def test_shorten_final_url_reports_nothing_for_text_that_is_not_an_ascii_web_address(text: str) -> None:
    assert shorten_final_url(text) is None


_URL_CHARACTERS = st.sampled_from("abcXYZ019/?#&=%.:@-_~[]")


@given(
    scheme=st.sampled_from(["http", "https", "HTTPS"]),
    host=st.text(alphabet="abc019.-", min_size=1, max_size=300),
    rest=st.text(alphabet=_URL_CHARACTERS, max_size=3 * MAX_URL_LENGTH),
)
def test_shorten_final_url_fits_the_limit_and_keeps_the_scheme_and_host(
    scheme: str, host: str, rest: str
) -> None:
    text = f"{scheme}://{host}/{rest}"

    shortened = shorten_final_url(text)

    assert shortened is not None
    assert len(shortened) <= MAX_URL_LENGTH
    assert shortened.isascii()
    assert urlsplit(shortened).scheme == urlsplit(text).scheme
    assert urlsplit(shortened).netloc == urlsplit(text).netloc
    if len(text) <= MAX_URL_LENGTH:
        assert shortened == text


@given(st.text(max_size=300))
def test_shorten_final_url_never_raises_and_never_goes_over_the_limit(text: str) -> None:
    shortened = shorten_final_url(text * 20)

    assert shortened is None or (0 < len(shortened) <= MAX_URL_LENGTH and shortened.isascii())
