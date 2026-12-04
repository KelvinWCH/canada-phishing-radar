import ipaddress
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest

from captures.capture_errors import CaptureError
from captures.request_policy import BlockReason, CanaryOrigin, RequestPolicy
from captures.socks_policy_proxy import (
    BlockedDestination,
    SocksPolicyProxy,
    SocksProtocolError,
    SocksReply,
    read_connect_request,
)
from tests.fakes import FakeAddressResolver, FakeClock, open_log_file

TIMEOUT_SECONDS: Final = 5.0
GREETING: Final = b"\x05\x01\x00"
RESOLVER: Final = FakeAddressResolver(
    {
        "intranet.example.test": [ipaddress.IPv4Address("10.0.0.5")],
        "mixed.example.test": [ipaddress.IPv4Address("192.168.1.9"), ipaddress.IPv6Address("fd00::9")],
        "rebinding.example.test": [ipaddress.IPv4Address("127.0.0.1")],
        "metadata.example.test": [ipaddress.IPv4Address("169.254.169.254")],
        "mapped.example.test": [ipaddress.IPv6Address("::ffff:127.0.0.1")],
    }
)


@contextmanager
def _running_proxy(tmp_path: Path, policy: RequestPolicy) -> Iterator[tuple[SocksPolicyProxy, int]]:
    with open_log_file(tmp_path / "proxy.jsonl", FakeClock()) as event_log:
        proxy = SocksPolicyProxy(policy=policy, resolver=RESOLVER, event_log=event_log)
        port = proxy.start()
        try:
            yield proxy, port
        finally:
            proxy.stop()


def _connect_request(host: str, port: int) -> bytes:
    address = ipaddress.ip_address(host) if host.replace(".", "").isdigit() else None
    if isinstance(address, ipaddress.IPv4Address):
        return b"\x05\x01\x00\x01" + address.packed + port.to_bytes(2, "big")
    name = host.encode("ascii")
    return b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big")


def _ask(proxy_port: int, request: bytes) -> tuple[bytes, socket.socket]:
    client = socket.create_connection(("127.0.0.1", proxy_port), timeout=TIMEOUT_SECONDS)
    client.sendall(GREETING)
    assert client.recv(2) == b"\x05\x00"
    client.sendall(request)
    return client.recv(10), client


@pytest.mark.parametrize(
    ("host", "reason"),
    [
        ("192.0.2.1", BlockReason.PRIVATE_ADDRESS),
        ("127.0.0.1", BlockReason.PRIVATE_ADDRESS),
        ("localhost", BlockReason.LOCAL_NAME),
        ("intranet.example.test", BlockReason.PRIVATE_ADDRESS),
        ("mixed.example.test", BlockReason.PRIVATE_ADDRESS),
    ],
)
def test_proxy_refuses_local_destinations_before_and_after_resolving(
    tmp_path: Path, host: str, reason: BlockReason
) -> None:
    with _running_proxy(tmp_path, RequestPolicy()) as (proxy, port):
        reply, client = _ask(port, _connect_request(host, 80))
        client.close()

        assert reply[1] == SocksReply.NOT_ALLOWED
        assert proxy.blocked_destinations == (BlockedDestination(host_text=host, port=80, reason=reason),)


def test_proxy_reports_names_that_do_not_resolve(tmp_path: Path) -> None:
    with _running_proxy(tmp_path, RequestPolicy()) as (proxy, port):
        reply, client = _ask(port, _connect_request("missing.example.test", 443))
        client.close()

        assert reply[1] == SocksReply.HOST_UNREACHABLE
        assert proxy.unresolved_host_names == ("missing.example.test",)
        assert proxy.blocked_destinations == ()


def test_proxy_relays_to_the_canary_origin_only(tmp_path: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as echo_server:
        echo_port: int = echo_server.getsockname()[1]
        threading.Thread(target=_echo_once, args=(echo_server,), daemon=True).start()
        policy = RequestPolicy(canary_origin=CanaryOrigin(echo_port))
        with _running_proxy(tmp_path, policy) as (_, port):
            reply, client = _ask(port, _connect_request("127.0.0.1", echo_port))
            with client:
                assert reply[1] == SocksReply.SUCCEEDED
                client.sendall(b"ping")
                assert client.recv(4) == b"ping"


def test_proxy_refuses_commands_other_than_connect(tmp_path: Path) -> None:
    with _running_proxy(tmp_path, RequestPolicy()) as (_, port):
        bind_request = b"\x05\x02\x00\x01" + bytes(4) + (80).to_bytes(2, "big")
        reply, client = _ask(port, bind_request)
        client.close()

        assert reply[1] == SocksReply.COMMAND_NOT_SUPPORTED


def test_proxy_refuses_clients_that_want_authentication(tmp_path: Path) -> None:
    with (
        _running_proxy(tmp_path, RequestPolicy()) as (_, port),
        socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT_SECONDS) as client,
    ):
        client.sendall(b"\x05\x01\x02")
        assert client.recv(2) == b"\x05\xff"


@pytest.mark.parametrize(
    ("request_bytes", "expected"),
    [
        (b"\x05\x01\x00\x01\xc0\x00\x02\x0a\x00\x50", ("192.0.2.10", 80)),
        (
            b"\x05\x01\x00\x04" + ipaddress.IPv6Address("2001:db8::1").packed + b"\x01\xbb",
            ("[2001:db8::1]", 443),
        ),
        (b"\x05\x01\x00\x03\x12login.example.test\x00\x50", ("login.example.test", 80)),
    ],
)
def test_read_connect_request_reads_every_address_type(
    request_bytes: bytes, expected: tuple[str, int]
) -> None:
    near, far = socket.socketpair()
    with near, far:
        far.sendall(request_bytes)
        destination = read_connect_request(near)

    assert (destination.host_text, destination.port) == expected


@pytest.mark.parametrize(
    "request_bytes",
    [
        b"\x04\x01\x00\x01\x7f\x00\x00\x01\x00\x50",
        b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x00",
        b"\x05\x01\x00\x09",
        b"\x05\x01\x00\x03\x02\xff\xfe\x00\x50",
        b"\x05\x01",
    ],
)
def test_read_connect_request_refuses_malformed_requests(request_bytes: bytes) -> None:
    near, far = socket.socketpair()
    with near, far:
        far.sendall(request_bytes)
        far.shutdown(socket.SHUT_WR)
        with pytest.raises(SocksProtocolError) as raised:
            read_connect_request(near)

    assert isinstance(raised.value, CaptureError)


def _echo_once(server: socket.socket) -> None:
    connection, _ = server.accept()
    with connection:
        connection.sendall(connection.recv(4))


def _name_request(name: str, port: int) -> bytes:
    encoded = name.encode("ascii")
    return b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded + port.to_bytes(2, "big")


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("2130706433", BlockReason.PRIVATE_ADDRESS),
        ("0x7f.1", BlockReason.PRIVATE_ADDRESS),
        ("127.1", BlockReason.PRIVATE_ADDRESS),
        ("0177.0.0.1", BlockReason.PRIVATE_ADDRESS),
        ("127.0.0.1.", BlockReason.PRIVATE_ADDRESS),
        ("::1", BlockReason.PRIVATE_ADDRESS),
        ("[::ffff:192.0.2.1]", BlockReason.PRIVATE_ADDRESS),
        ("LOCALHOST", BlockReason.LOCAL_NAME),
        ("localhost.", BlockReason.LOCAL_NAME),
        ("canary.localhost", BlockReason.LOCAL_NAME),
        ("intranet", BlockReason.LOCAL_NAME),
        ("exa%6dple.test", BlockReason.MALFORMED_ADDRESS),
        ("127.0.0.1\\.example.test", BlockReason.MALFORMED_ADDRESS),
    ],
)
def test_proxy_refuses_addresses_and_local_names_sent_as_a_name(
    tmp_path: Path, name: str, reason: BlockReason
) -> None:
    with _running_proxy(tmp_path, RequestPolicy()) as (proxy, port):
        reply, client = _ask(port, _name_request(name, 8000))
        client.close()

        assert reply[1] == SocksReply.NOT_ALLOWED
        assert proxy.blocked_destinations == (BlockedDestination(host_text=name, port=8000, reason=reason),)


@pytest.mark.parametrize("text", ["::1", "::ffff:127.0.0.1", "fe80::1", "fd00::9", "64:ff9b::7f00:1"])
def test_proxy_refuses_local_ipv6_addresses(tmp_path: Path, text: str) -> None:
    request = b"\x05\x01\x00\x04" + ipaddress.IPv6Address(text).packed + (443).to_bytes(2, "big")

    with _running_proxy(tmp_path, RequestPolicy()) as (proxy, port):
        reply, client = _ask(port, request)
        client.close()

        assert reply[1] == SocksReply.NOT_ALLOWED
        assert [blocked.reason for blocked in proxy.blocked_destinations] == [BlockReason.PRIVATE_ADDRESS]


@pytest.mark.parametrize("name", ["rebinding.example.test", "metadata.example.test", "mapped.example.test"])
def test_proxy_never_connects_to_a_listener_behind_a_public_looking_name(tmp_path: Path, name: str) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(0.2)
        listener_port: int = listener.getsockname()[1]
        with _running_proxy(tmp_path, RequestPolicy()) as (proxy, port):
            reply, client = _ask(port, _name_request(name, listener_port))
            client.close()

            assert reply[1] == SocksReply.NOT_ALLOWED
            assert proxy.blocked_destinations == (
                BlockedDestination(host_text=name, port=listener_port, reason=BlockReason.PRIVATE_ADDRESS),
            )
        with pytest.raises(TimeoutError):
            listener.accept()


def test_canary_origin_does_not_open_the_proxy_to_anything_else_local(tmp_path: Path) -> None:
    with (
        socket.create_server(("127.0.0.1", 0)) as canary_server,
        socket.create_server(("127.0.0.1", 0)) as other_listener,
    ):
        other_listener.settimeout(0.2)
        canary_port: int = canary_server.getsockname()[1]
        other_port: int = other_listener.getsockname()[1]
        policy = RequestPolicy(canary_origin=CanaryOrigin(canary_port))
        requests = [
            _connect_request("127.0.0.1", other_port),
            _name_request("localhost", canary_port),
            _name_request("rebinding.example.test", canary_port),
            _name_request("127.1", other_port),
            b"\x05\x01\x00\x04" + ipaddress.IPv6Address("::1").packed + canary_port.to_bytes(2, "big"),
        ]
        with _running_proxy(tmp_path, policy) as (proxy, port):
            own_port_request = _connect_request("127.0.0.1", port)
            for request in [*requests, own_port_request]:
                reply, client = _ask(port, request)
                client.close()
                assert reply[1] == SocksReply.NOT_ALLOWED

            assert len(proxy.blocked_destinations) == len(requests) + 1
        with pytest.raises(TimeoutError):
            other_listener.accept()
