from ipaddress import IPv4Address

from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.public_site.private_detail_scanner import (
    HOME_NETWORK_ADDRESS,
    UPLOAD_KEY,
    VPN_NAME,
    PrivateDetailScanner,
)

SECRET = "abcdef0123456789abcdef"  # noqa: S105


def _scanner() -> PrivateDetailScanner:
    return PrivateDetailScanner(
        private_addresses=[IPv4Address("192.0.2.1"), IPv4Address("10.99.50.1"), IPv4Address("9.9.9.9")],
        secret_values=[SECRET, "short"],
    )


def test_finds_an_address_in_a_private_networks_slash_24_plain_or_defanged() -> None:
    scanner = _scanner()

    assert scanner.find_private_details("router at 192.0.2.254") == [HOME_NETWORK_ADDRESS]
    assert scanner.find_private_details("bridge 10[.]99[.]50[.]7 dropped") == [HOME_NETWORK_ADDRESS]


def test_ignores_addresses_that_only_end_like_a_private_network() -> None:
    assert _scanner().find_private_details("hosted on 110.99.50.7 and 10.99.51.7") == []


def test_matches_a_public_address_only_exactly() -> None:
    scanner = _scanner()

    assert scanner.find_private_details("9.9.9.9") == [HOME_NETWORK_ADDRESS]
    assert scanner.find_private_details("9.9.9.90 and 9.9.9.8") == []


def test_finds_the_vpn_name_in_any_case() -> None:
    assert _scanner().find_private_details("exit through MULLVAD and WireGuard") == [VPN_NAME]


def test_finds_a_secret_but_never_a_short_one() -> None:
    scanner = _scanner()

    assert scanner.find_private_details(f"key={SECRET}") == [UPLOAD_KEY]
    assert scanner.find_private_details("a short answer") == []


def test_skips_addresses_in_facts_about_candidates() -> None:
    scanner = _scanner()

    assert scanner.find_private_details("hosted on 192[.]0[.]2[.]80", is_about_candidates=True) == []
    assert scanner.find_private_details("mullvad", is_about_candidates=True) == [VPN_NAME]


def test_names_each_kind_once() -> None:
    found = _scanner().find_private_details(f"192.0.2.3 192.0.2.4 mullvad {SECRET} {SECRET}")

    assert found == [HOME_NETWORK_ADDRESS, VPN_NAME, UPLOAD_KEY]


@given(st.text(alphabet=st.characters(categories=("L", "Zs"), exclude_characters="mMwW")))
def test_finds_nothing_in_text_without_digits_or_the_vpns_letters(text: str) -> None:
    assert _scanner().find_private_details(text) == []
