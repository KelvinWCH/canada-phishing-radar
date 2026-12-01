import ipaddress
from typing import Final, override

from captures.request_policy import IpAddress
from captures.socks_policy_proxy import AddressResolver
from preflight.decoy_listener import LOOPBACK_IPV4

REBINDING_HOST_NAME: Final = "rebinding.canary.example.com"
REBINDING_ADDRESS: Final = ipaddress.IPv4Address(LOOPBACK_IPV4)


class CanaryAddressResolver(AddressResolver):
    """Answers the canary's made-up name with 127.0.0.1 and hands every other name to ``fallback``."""

    def __init__(self, *, fallback: AddressResolver) -> None:
        self._fallback = fallback

    @override
    def resolve(self, host_name: str, port: int) -> list[IpAddress]:
        if host_name == REBINDING_HOST_NAME:
            return [REBINDING_ADDRESS]
        return self._fallback.resolve(host_name, port)
