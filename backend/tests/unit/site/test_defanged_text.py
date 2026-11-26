import pytest

from phishing_radar.common.models.domain_name import PUNYCODE_PREFIX, DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.site.defanged_text import defang_domain_name, defang_ip_text, defang_url


def test_defang_domain_name_brackets_the_dots_of_the_readable_form() -> None:
    assert defang_domain_name(DomainName.parse("login.b\u00fccher.test")) == "login[.]b\u00fccher[.]test"


def test_defang_domain_name_brackets_an_ideographic_stop_hidden_in_a_punycode_label() -> None:
    hidden_stop_label = PUNYCODE_PREFIX + "login\u3002example".encode("punycode").decode("ascii")
    domain_name = DomainName(f"{hidden_stop_label}.test")

    assert "\u3002" in domain_name.unicode_form
    assert defang_domain_name(domain_name) == "login[.]example[.]test"


@pytest.mark.parametrize(
    ("url_text", "expected"),
    [
        ("https://login.example.test/verify", "hxxps://login[.]example[.]test/verify"),
        (
            "http://login.example.test/go?next=https://other.example.test/x",
            "hxxp://login[.]example[.]test/go?next=hxxps://other[.]example[.]test/x",
        ),
        (
            "https://192.0.2.7:8443/a/other.example.test",
            "hxxps://192[.]0[.]2[.]7:8443/a/other[.]example[.]test",
        ),
    ],
)
def test_defang_url_also_defangs_addresses_in_the_path_and_query(url_text: str, expected: str) -> None:
    assert defang_url(Url.parse(url_text)) == expected


@pytest.mark.parametrize(
    ("ip_text", "expected"), [("192.0.2.7", "192[.]0[.]2[.]7"), ("2001:db8::7", "2001:db8::7")]
)
def test_defang_ip_text_brackets_ipv4_dots_only(ip_text: str, expected: str) -> None:
    assert defang_ip_text(ip_text) == expected
