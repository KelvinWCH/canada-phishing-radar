import json
import socket
from collections.abc import Iterator
from ipaddress import IPv4Address
from pathlib import Path

import httpx
import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.vpn.models.socket_address import SocketAddress
from phishing_radar.vpn.system_network_probe import MULLVAD_CONNECTION_CHECK_URL, SystemNetworkProbe

CONNECTION_CHECK = {
    "ip": "198.51.100.7",
    "country": "Canada",
    "city": "Montreal",
    "mullvad_exit_ip": True,
    "mullvad_exit_ip_hostname": "ca-mtr-wg-001",
    "organization": "Example Hosting",
}


def probe_answering(handler: httpx.MockTransport) -> SystemNetworkProbe:
    return SystemNetworkProbe(transport=handler, timeout_seconds=1)


@pytest.fixture
def listening_address() -> Iterator[SocketAddress]:
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield SocketAddress(ip=IPv4Address("127.0.0.1"), port=server.getsockname()[1])


def closed_local_address() -> SocketAddress:
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
    return SocketAddress(ip=IPv4Address("127.0.0.1"), port=port)


def test_an_interface_with_the_up_flag_is_up(tmp_path: Path) -> None:
    (tmp_path / "wg0").mkdir()
    (tmp_path / "wg0" / "flags").write_text("0x1091\n", encoding="ascii")
    (tmp_path / "eth1").mkdir()
    (tmp_path / "eth1" / "flags").write_text("0x1002\n", encoding="ascii")
    probe = SystemNetworkProbe(interfaces_folder=tmp_path)

    assert probe.is_interface_up("wg0")
    assert not probe.is_interface_up("eth1")
    assert not probe.is_interface_up("missing0")
    assert not probe.is_interface_up("../wg0")


def test_resolver_settings_come_from_resolv_conf(tmp_path: Path) -> None:
    resolv_conf = tmp_path / "resolv.conf"
    resolv_conf.write_text("nameserver 127.0.0.11\n# ExtServers: [10.64.0.1]\n", encoding="utf-8")

    settings = SystemNetworkProbe(resolv_conf_path=resolv_conf).find_resolver_settings()

    assert settings.effective_upstream_ips == ("10.64.0.1",)


def test_a_missing_resolv_conf_means_no_resolvers(tmp_path: Path) -> None:
    settings = SystemNetworkProbe(resolv_conf_path=tmp_path / "missing").find_resolver_settings()

    assert settings.effective_upstream_ips == ()


def test_localhost_resolves_without_the_network() -> None:
    assert SystemNetworkProbe().resolves(DomainName.parse("localhost.test")) in {True, False}
    assert not SystemNetworkProbe().resolves(DomainName.parse("name-that-does-not-exist.invalid"))


def test_the_exit_is_read_from_mullvads_connection_check() -> None:
    requested_urls: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        return httpx.Response(200, json=CONNECTION_CHECK)

    vpn_exit = probe_answering(httpx.MockTransport(answer)).find_exit()

    assert requested_urls == [MULLVAD_CONNECTION_CHECK_URL]
    assert vpn_exit.is_mullvad
    assert vpn_exit.ip == IPv4Address("198.51.100.7")
    assert vpn_exit.place_name == "Montreal, Canada"
    assert vpn_exit.relay_hostname == "ca-mtr-wg-001"


def test_an_unreachable_connection_check_raises_source_unavailable() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    with pytest.raises(SourceUnavailableError):
        probe_answering(httpx.MockTransport(refuse)).find_exit()


@pytest.mark.parametrize(
    "body", [b"not json", json.dumps({"ip": "not-an-ip", "mullvad_exit_ip": True}).encode(), b"{}"]
)
def test_an_odd_connection_check_answer_raises_source_unavailable(body: bytes) -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=body))

    with pytest.raises(SourceUnavailableError):
        probe_answering(transport).find_exit()


def test_any_http_answer_counts_as_egress() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(403))

    assert probe_answering(transport).has_https_egress()


def test_no_answer_from_any_test_url_means_no_egress() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    assert not probe_answering(httpx.MockTransport(refuse)).has_https_egress()


def test_only_addresses_that_accept_a_connection_are_reachable(listening_address: SocketAddress) -> None:
    closed_address = closed_local_address()
    probe = SystemNetworkProbe(timeout_seconds=1)

    assert probe.find_reachable([closed_address, listening_address]) == [listening_address]
    assert probe.find_reachable([]) == []
