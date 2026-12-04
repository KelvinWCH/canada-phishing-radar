import contextlib
import ipaddress
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_errors import InvalidUrlError
from captures.request_policy import (
    BLOCKED_IPV4_NETWORKS,
    BLOCKED_IPV6_NETWORKS,
    BlockReason,
    CanaryOrigin,
    HostName,
    RequestPolicy,
    parse_host,
)

FULLWIDTH_LOOPBACK: Final = "127.0.0.1".translate({ord(digit): 0xFF10 + int(digit) for digit in "0123456789"})

blocked_ipv4_addresses = st.sampled_from(BLOCKED_IPV4_NETWORKS).flatmap(
    lambda network: st.integers(int(network.network_address), int(network.broadcast_address)).map(
        ipaddress.IPv4Address
    )
)
blocked_ipv6_addresses = st.sampled_from(BLOCKED_IPV6_NETWORKS).flatmap(
    lambda network: st.integers(int(network.network_address), int(network.broadcast_address)).map(
        ipaddress.IPv6Address
    )
)


def _browser_spellings(address: ipaddress.IPv4Address) -> list[str]:
    value = int(address)
    parts = list(address.packed)
    return [
        str(address),
        f"{address}.",
        str(value),
        hex(value),
        hex(value).upper().replace("0X", "0x"),
        "0" + format(value, "o"),
        ".".join(hex(part) for part in parts),
        ".".join("0" + format(part, "o") for part in parts),
        f"{parts[0]}.{parts[1]}.{parts[2] * 256 + parts[3]}",
        f"{parts[0]}.{parts[1] * 65536 + parts[2] * 256 + parts[3]}",
    ]


@given(blocked_ipv4_addresses)
def test_every_browser_spelling_of_a_blocked_ipv4_address_is_blocked(address: ipaddress.IPv4Address) -> None:
    policy = RequestPolicy()
    for spelling in _browser_spellings(address):
        assert parse_host(spelling) == address
        assert policy.find_block_reason_for_url(f"http://{spelling}/") is BlockReason.PRIVATE_ADDRESS


@given(blocked_ipv6_addresses)
def test_blocked_ipv6_addresses_are_blocked(address: ipaddress.IPv6Address) -> None:
    assert RequestPolicy().find_block_reason_for_url(f"https://[{address}]/") is BlockReason.PRIVATE_ADDRESS


@given(st.text(max_size=80))
def test_parse_host_either_reads_a_host_or_raises_invalid_url_error(text: str) -> None:
    with contextlib.suppress(InvalidUrlError):
        parse_host(text)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://127.1:8000/",
        "http://2130706433/",
        "http://0x7f.0.0.1/",
        "http://0.0.0.0:80/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:192.0.2.1]/",
        "http://[64:ff9b::c0a8:3201]/",
        "http://[2002:c0a8:3201::1]/",
        "http://[fe80::1]/",
        "http://[fd00::1]/",
        "http://192.0.2.1/",
        "http://192.0.2.3:22/",
        "http://172.17.0.1/",
        "http://10.0.0.1/",
        "http://100.64.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://224.0.0.251/",
        "http://255.255.255.255/",
        f"http://{FULLWIDTH_LOOPBACK}/",
    ],
)
def test_local_and_private_addresses_are_blocked(url: str) -> None:
    assert RequestPolicy().find_block_reason_for_url(url) is BlockReason.PRIVATE_ADDRESS


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/",
        "http://LOCALHOST:8000/",
        "http://canary.localhost/",
        "http://printer.local/",
        "http://router.home.arpa/",
        "http://metadata.cloud.internal/",
        "http://intranet/",
        "http://db.localdomain/",
    ],
)
def test_local_names_are_blocked(url: str) -> None:
    assert RequestPolicy().find_block_reason_for_url(url) is BlockReason.LOCAL_NAME


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://files.example.com/",
        "data:text/html,hi",
        "javascript:alert(1)",
        "ws://example.com/",
    ],
)
def test_other_schemes_are_blocked(url: str) -> None:
    assert RequestPolicy().find_block_reason_for_url(url) is BlockReason.SCHEME_NOT_ALLOWED


@pytest.mark.parametrize(
    "url",
    [
        "http:///nohost",
        "http://[fe80::1%25eth0]/",
        "http://exa mple.com/",
        "http://1.2.3.4.5/",
        "http://256.1.1.1/",
        "http://127.0.0.1\\@login.example.test/",
        "http://127.0.0.1:80\\@login.example.test/",
        "http://login.example.test\\.localhost/",
        "http://127.0.0.1../",
        "http://127.0.0.1:80:80/",
        "http://localhost%00.example.test/",
    ],
)
def test_malformed_addresses_are_blocked(url: str) -> None:
    assert RequestPolicy().find_block_reason_for_url(url) is BlockReason.MALFORMED_ADDRESS


@pytest.mark.parametrize(
    "url",
    [
        "https://login.example.test/",
        "http://login.example.com:8080/path?q=1",
        "https://xn--bcher-kva.example/",
        "https://bücher.example/",
        "http://192.0.3.1/",
        "https://[2600::1]/",
    ],
)
def test_public_web_addresses_are_allowed(url: str) -> None:
    assert RequestPolicy().find_block_reason_for_url(url) is None


def test_canary_origin_allows_only_its_own_ip_literal_and_port() -> None:
    policy = RequestPolicy(canary_origin=CanaryOrigin(41000))

    assert policy.find_block_reason_for_url("http://127.0.0.1:41000/canary.html") is None
    assert policy.find_block_reason_for_url("http://127.0.0.1:41001/") is BlockReason.PRIVATE_ADDRESS
    assert policy.find_block_reason_for_url("http://localhost:41000/") is BlockReason.LOCAL_NAME
    assert policy.find_block_reason_for_url("http://127.0.0.2:41000/") is BlockReason.PRIVATE_ADDRESS


def test_canary_origin_never_allows_a_resolved_address() -> None:
    policy = RequestPolicy(canary_origin=CanaryOrigin(41000))

    assert (
        policy.find_block_reason_for_address(ipaddress.IPv4Address("127.0.0.1"))
        is BlockReason.PRIVATE_ADDRESS
    )


def test_production_policy_has_no_canary_exception() -> None:
    assert RequestPolicy().find_block_reason_for_url("http://127.0.0.1:41000/") is BlockReason.PRIVATE_ADDRESS


@pytest.mark.parametrize("port", [0, 65536, -1])
def test_canary_origin_rejects_ports_out_of_range(port: int) -> None:
    with pytest.raises(InvalidUrlError):
        CanaryOrigin(port)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Login.Example.TEST", HostName("login.example.test")),
        ("login.example.test.", HostName("login.example.test")),
        ("bücher.example", HostName("xn--bcher-kva.example")),
        ("0x7f.1", ipaddress.IPv4Address("127.0.0.1")),
        ("0x", ipaddress.IPv4Address("0.0.0.0")),
        ("[::1]", ipaddress.IPv6Address("::1")),
    ],
)
def test_parse_host_reads_hosts_the_way_a_browser_does(text: str, expected: object) -> None:
    assert parse_host(text) == expected


@pytest.mark.parametrize("text", ["", "a..b", "exa_mple%2e.com", "1.2.3.4.5", "0x1g.1", "fe80::1%eth0", "["])
def test_parse_host_refuses_hosts_a_browser_would_refuse_or_reinterpret(text: str) -> None:
    with pytest.raises(InvalidUrlError):
        parse_host(text)


@pytest.mark.parametrize(
    "url",
    [
        "http://login.example.test@127.0.0.1/",
        "http://login.example.test:443@127.0.0.1/",
        "http://login.example.test%2f@127.0.0.1/",
        "http://127.0.0.1#@login.example.test/",
        "http://127.0.0.1?@login.example.test/",
        "HTTP://127.0.0.1/",
        "http://127.0.0.1./",
        "http://0/",
        "http://0x7f000001/",
        "http://017700000001/",
        "http://[::127.0.0.1]/",
        "http://[::ffff:7f00:1]/",
        "http://[0:0:0:0:0:ffff:127.0.0.1]/",
        "http://\N{CIRCLED DIGIT ONE}\N{CIRCLED DIGIT TWO}\N{CIRCLED DIGIT SEVEN}.0.0.1/",
        "http://127\N{IDEOGRAPHIC FULL STOP}0\N{IDEOGRAPHIC FULL STOP}0\N{IDEOGRAPHIC FULL STOP}1/",
    ],
)
def test_addresses_hidden_behind_url_tricks_are_blocked(url: str) -> None:
    assert RequestPolicy().find_block_reason_for_url(url) is BlockReason.PRIVATE_ADDRESS


@pytest.mark.parametrize(
    "url",
    [
        "http://LOCALHOST./",
        "http://localho\N{SOFT HYPHEN}st/",
        "http://\N{CIRCLED LATIN SMALL LETTER L}ocalhost/",
        "http://login.example.test@localhost/",
    ],
)
def test_local_names_hidden_behind_url_tricks_are_blocked(url: str) -> None:
    assert RequestPolicy().find_block_reason_for_url(url) is BlockReason.LOCAL_NAME


DEPLOYMENT_ADDRESSES: Final = (
    "10.64.0.1",
    "10.231.51.1",
    "10.231.51.2",
    "192.0.2.1",
    "192.0.2.3",
    "172.17.0.1",
    "127.0.0.11",
    "169.254.169.254",
)


@pytest.mark.parametrize("text", DEPLOYMENT_ADDRESSES)
def test_addresses_of_this_deployment_are_blocked_as_literals_and_as_resolved_addresses(text: str) -> None:
    address = ipaddress.IPv4Address(text)
    canary_policy = RequestPolicy(canary_origin=CanaryOrigin(41000))

    for policy in (RequestPolicy(), canary_policy):
        assert policy.find_block_reason_for_address(address) is BlockReason.PRIVATE_ADDRESS
        assert policy.find_block_reason_for_destination(text, 41000) is BlockReason.PRIVATE_ADDRESS
        assert policy.find_block_reason_for_url(f"http://{text}:41000/") is BlockReason.PRIVATE_ADDRESS


@given(st.ip_addresses())
def test_no_address_python_calls_non_global_is_ever_allowed(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> None:
    if not address.is_global:
        assert RequestPolicy().find_block_reason_for_address(address) is BlockReason.PRIVATE_ADDRESS


@given(st.ip_addresses(v=4))
def test_ipv6_forms_that_embed_an_ipv4_address_are_blocked_whatever_it_is(
    address: ipaddress.IPv4Address,
) -> None:
    policy = RequestPolicy()
    value = int(address)
    embedded_forms = [
        ipaddress.IPv6Address(0xFFFF_0000_0000 | value),
        ipaddress.IPv6Address(value),
        ipaddress.IPv6Address((0x0064_FF9B << 96) | value),
        ipaddress.IPv6Address((0x2002 << 112) | (value << 80)),
    ]

    for embedded in embedded_forms:
        assert policy.find_block_reason_for_address(embedded) is BlockReason.PRIVATE_ADDRESS
        assert policy.find_block_reason_for_url(f"http://[{embedded}]/") is BlockReason.PRIVATE_ADDRESS
    assert policy.find_block_reason_for_url(f"http://[::ffff:{address}]/") is BlockReason.PRIVATE_ADDRESS
