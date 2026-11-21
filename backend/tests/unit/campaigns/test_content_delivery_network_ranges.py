import ipaddress

import pytest

from phishing_radar.campaigns.content_delivery_network_ranges import ContentDeliveryNetworkRanges
from phishing_radar.common.models.errors import InvalidValueError

RANGES_TEXT = """\
# Documentation ranges standing in for a content delivery network
198.51.100.0/24   # IPv4

2001:db8:1::/48
"""


def test_parse_skips_comments_and_blank_lines() -> None:
    assert ContentDeliveryNetworkRanges.parse(RANGES_TEXT).network_count == 2


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("198.51.100.0", True),
        ("198.51.100.255", True),
        ("198.51.101.1", False),
        ("203.0.113.7", False),
        ("2001:db8:1::5", True),
        ("2001:db8:1:ffff::1", True),
        ("2001:db8:2::5", False),
    ],
)
def test_includes_checks_addresses_of_both_families(ip: str, expected: bool) -> None:
    ranges = ContentDeliveryNetworkRanges.parse(RANGES_TEXT)

    assert ranges.includes(ipaddress.ip_address(ip)) is expected


@pytest.mark.parametrize(
    "line", ["not-a-network", "198.51.100.7/24", "198.51.100.0/33", "2001:db8::/129", "198.51.100"]
)
def test_parse_rejects_a_bad_line_and_names_its_number(line: str) -> None:
    with pytest.raises(InvalidValueError, match="line 2 "):
        ContentDeliveryNetworkRanges.parse(f"# header\n{line}\n")


def test_no_networks_include_nothing() -> None:
    ranges = ContentDeliveryNetworkRanges.parse("# nothing yet\n")

    assert ranges.network_count == 0
    assert not ranges.includes(ipaddress.ip_address("198.51.100.1"))


def test_load_cloudflare_reads_the_ranges_shipped_with_the_package() -> None:
    ranges = ContentDeliveryNetworkRanges.load_cloudflare()

    assert ranges.network_count == 22
    assert ranges.includes(ipaddress.ip_address("104.16.0.1"))
    assert ranges.includes(ipaddress.ip_address("2606:4700::1"))
    assert not ranges.includes(ipaddress.ip_address("203.0.113.10"))
    assert not ranges.includes(ipaddress.ip_address("2001:db8::1"))
