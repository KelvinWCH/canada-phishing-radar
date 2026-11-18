from collections.abc import Sequence
from ipaddress import IPv4Address
from typing import override

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.vpn.interfaces.network_probe import NetworkProbe
from phishing_radar.vpn.models.resolver_settings import ResolverSettings
from phishing_radar.vpn.models.socket_address import SocketAddress
from phishing_radar.vpn.models.vpn_exit import TunnelState, VpnExit
from tests.fakes.fake_tunnel_control import FakeTunnelControl

MULLVAD_EXIT = VpnExit(
    ip=IPv4Address("198.51.100.7"),
    is_mullvad=True,
    city="Montreal",
    country="Canada",
    relay_hostname="ca-mtr-wg-001",
)
DOCKER_RESOLVER = ResolverSettings(
    nameserver_ips=("127.0.0.11",), upstream_ips=("10.64.0.1",), search_domains=()
)


class FakeNetworkProbe(NetworkProbe):
    """A well-behaved VPN namespace by default; tests flip fields to simulate faults."""

    def __init__(self, tunnel_control: FakeTunnelControl) -> None:
        self._tunnel_control = tunnel_control
        self.up_interface_names = {"wg0"}
        self.resolver_settings = DOCKER_RESOLVER
        self.vpn_exit: VpnExit | None = MULLVAD_EXIT
        self.leaks_https_when_down = False
        self.leaks_dns_when_down = False
        self.reachable_addresses: set[SocketAddress] = set()
        self.probed_addresses: list[SocketAddress] = []

    def _is_tunnel_up(self) -> bool:
        return self._tunnel_control.state is TunnelState.UP

    @override
    def is_interface_up(self, interface_name: str) -> bool:
        return interface_name in self.up_interface_names

    @override
    def find_resolver_settings(self) -> ResolverSettings:
        return self.resolver_settings

    @override
    def resolves(self, domain_name: DomainName) -> bool:
        return self._is_tunnel_up() or self.leaks_dns_when_down

    @override
    def find_exit(self) -> VpnExit:
        if self.vpn_exit is None or not self._is_tunnel_up():
            raise SourceUnavailableError("Mullvad connection check failed: ConnectError")
        return self.vpn_exit

    @override
    def has_https_egress(self) -> bool:
        return self._is_tunnel_up() or self.leaks_https_when_down

    @override
    def find_reachable(self, addresses: Sequence[SocketAddress]) -> list[SocketAddress]:
        self.probed_addresses.extend(addresses)
        return [address for address in addresses if address in self.reachable_addresses]
