import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.rdap_bootstrap import RdapBootstrap
from tests.examples.fixture_files import read_fixture


@pytest.fixture
def bootstrap() -> RdapBootstrap:
    return RdapBootstrap.parse(read_fixture("rdap_bootstrap.json"))


def _base_url_text(bootstrap: RdapBootstrap, name: str) -> str | None:
    base_url = bootstrap.find_base_url(DomainName.parse(name))
    return None if base_url is None else str(base_url)


def test_find_base_url_uses_the_server_listed_for_the_tld(bootstrap: RdapBootstrap) -> None:
    assert _base_url_text(bootstrap, "examplebank-login.test") == "https://rdap.example.com/test/v1/"


def test_find_base_url_prefers_https_when_a_service_lists_both(bootstrap: RdapBootstrap) -> None:
    assert _base_url_text(bootstrap, "examplebank.example") == "https://rdap.example.net/example/"


def test_find_base_url_prefers_the_longest_listed_suffix_and_adds_the_trailing_slash(
    bootstrap: RdapBootstrap,
) -> None:
    assert _base_url_text(bootstrap, "examplebank.co.test") == "https://rdap.example.org/co-test/"


def test_find_base_url_matches_internationalized_tlds_in_punycode(bootstrap: RdapBootstrap) -> None:
    assert _base_url_text(bootstrap, "examplebank.テスト") == "https://rdap.example.net/example/"


def test_a_registry_that_lists_only_plain_http_gets_no_lookups(bootstrap: RdapBootstrap) -> None:
    assert _base_url_text(bootstrap, "examplebank.localhost") is None


@pytest.mark.parametrize("name", ["examplebank.invalid", "examplebank.onion"])
def test_find_base_url_returns_none_for_tlds_without_a_server(bootstrap: RdapBootstrap, name: str) -> None:
    assert _base_url_text(bootstrap, name) is None


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"{}",
        b'{"services": "nope"}',
        b'{"services": [[["test"], [42]]]}',
        b'{"services": []}',
        b'{"services": [[["test"]]]}',
        b'{"services": [[["test"], ["ftp://rdap.example.com/"]]]}',
    ],
)
def test_parse_rejects_malformed_or_empty_files(raw: bytes) -> None:
    with pytest.raises(InvalidValueError):
        RdapBootstrap.parse(raw)
