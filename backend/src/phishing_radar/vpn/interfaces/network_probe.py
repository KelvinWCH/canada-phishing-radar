from abc import ABC, abstractmethod
from collections.abc import Sequence

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.vpn.models.resolver_settings import ResolverSettings
from phishing_radar.vpn.models.socket_address import SocketAddress
from phishing_radar.vpn.models.vpn_exit import VpnExit


class NetworkProbe(ABC):
    """Answers yes/no questions about this namespace's network: interfaces, DNS, egress, reachability."""

    @abstractmethod
    def is_interface_up(self, interface_name: str) -> bool: ...

    @abstractmethod
    def find_resolver_settings(self) -> ResolverSettings: ...

    @abstractmethod
    def resolves(self, domain_name: DomainName) -> bool: ...

    @abstractmethod
    def find_exit(self) -> VpnExit: ...

    @abstractmethod
    def has_https_egress(self) -> bool: ...

    @abstractmethod
    def find_reachable(self, addresses: Sequence[SocketAddress]) -> list[SocketAddress]: ...
