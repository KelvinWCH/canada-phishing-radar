import ipaddress

import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url


def test_parse_splits_a_full_url_into_parts() -> None:
    url = Url.parse("HTTPS://Login.Example.test:8443/sign-in?next=%2Faccount#top")

    assert url.scheme == "https"
    assert url.host == DomainName("login.example.test")
    assert url.port == 8443
    assert url.path == "/sign-in"
    assert url.query == "next=%2Faccount"


def test_parse_reads_a_bare_host_as_http() -> None:
    url = Url.parse("example.test/login")

    assert url.scheme == "http"
    assert url.domain_name == DomainName("example.test")
    assert url.path == "/login"


def test_parse_uses_the_real_host_when_a_url_hides_a_brand_before_the_at_sign() -> None:
    url = Url.parse("https://examplebank.test@evil.test/login")

    assert url.domain_name == DomainName("evil.test")


def test_parse_keeps_ip_addresses_as_ip_addresses() -> None:
    url = Url.parse("http://192.0.2.10/login")

    assert url.host == ipaddress.IPv4Address("192.0.2.10")
    assert url.domain_name is None


@pytest.mark.parametrize(
    "raw",
    [
        "ftp://example.test/file",
        "https://example.test:99999/",
        "https://",
        "https://[::1/",
        "https://exa mple.test/",
    ],
)
def test_parse_rejects_invalid_urls(raw: str) -> None:
    with pytest.raises(InvalidValueError):
        Url.parse(raw)


@pytest.mark.parametrize(
    "text",
    ["https://example.test/", "http://example.test:8080/a/b?c=d", "https://[2001:db8::1]/login"],
)
def test_text_form_round_trips(text: str) -> None:
    assert str(Url.parse(text)) == text


def test_defanged_form_cannot_be_clicked() -> None:
    assert Url.parse("https://login.example.test/a.php").defanged() == "hxxps://login[.]example[.]test/a.php"
