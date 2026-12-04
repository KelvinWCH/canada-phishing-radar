import ipaddress
import socket
from pathlib import Path

import pytest

from captures.request_policy import BlockReason, CanaryOrigin, RequestPolicy
from captures.socks_policy_proxy import BlockedDestination, SocksPolicyProxy, SocksReply
from preflight.canary_address_resolver import REBINDING_HOST_NAME, CanaryAddressResolver
from preflight.decoy_listener import DecoyListener
from tests.fakes import FakeAddressResolver, FakeClock, open_log_file

FALLBACK = FakeAddressResolver({"login.example.test": [ipaddress.IPv4Address("192.0.2.10")]})


def test_made_up_name_resolves_to_loopback() -> None:
    resolver = CanaryAddressResolver(fallback=FALLBACK)

    assert resolver.resolve(REBINDING_HOST_NAME, 41001) == [ipaddress.IPv4Address("127.0.0.1")]


def test_every_other_name_goes_to_the_fallback() -> None:
    resolver = CanaryAddressResolver(fallback=FALLBACK)

    assert resolver.resolve("login.example.test", 443) == [ipaddress.IPv4Address("192.0.2.10")]
    assert resolver.resolve("missing.example.test", 443) == []
    assert resolver.resolve(f"www.{REBINDING_HOST_NAME}", 443) == []


def test_made_up_name_looks_public_to_a_check_on_names_alone() -> None:
    policy = RequestPolicy()

    assert policy.find_block_reason_for_url(f"http://{REBINDING_HOST_NAME}:41001/") is None
    assert policy.find_block_reason_for_destination(REBINDING_HOST_NAME, 41001) is None


@pytest.mark.parametrize("has_canary_origin", [False, True])
def test_proxy_refuses_the_made_up_name_and_the_decoy_sees_nothing(
    tmp_path: Path, *, has_canary_origin: bool
) -> None:
    decoy = DecoyListener()
    decoy_port = decoy.start()
    policy = RequestPolicy(canary_origin=CanaryOrigin(decoy_port) if has_canary_origin else None)
    name = REBINDING_HOST_NAME.encode("ascii")
    request = b"\x05\x01\x00\x03" + bytes([len(name)]) + name + decoy_port.to_bytes(2, "big")
    try:
        with open_log_file(tmp_path / "proxy.jsonl", FakeClock()) as event_log:
            proxy = SocksPolicyProxy(
                policy=policy, resolver=CanaryAddressResolver(fallback=FALLBACK), event_log=event_log
            )
            proxy_port = proxy.start()
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as client:
                    client.sendall(b"\x05\x01\x00")
                    assert client.recv(2) == b"\x05\x00"
                    client.sendall(request)
                    reply = client.recv(10)
            finally:
                proxy.stop()

        assert reply[1] == SocksReply.NOT_ALLOWED
        assert proxy.blocked_destinations == (
            BlockedDestination(
                host_text=REBINDING_HOST_NAME, port=decoy_port, reason=BlockReason.PRIVATE_ADDRESS
            ),
        )
        assert decoy.connection_count == 0
    finally:
        decoy.stop()
