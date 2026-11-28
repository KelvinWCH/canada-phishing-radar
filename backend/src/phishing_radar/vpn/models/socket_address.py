from dataclasses import dataclass
from ipaddress import IPv4Address, ip_address
from typing import Final, Self, override

from phishing_radar.common.models.errors import InvalidValueError

MIN_PORT: Final = 1
MAX_PORT: Final = 65_535


@dataclass(frozen=True, slots=True, kw_only=True)
class SocketAddress:
    """One IPv4 address and port, written as ``192.0.2.1:80``."""

    ip: IPv4Address
    port: int

    def __post_init__(self) -> None:
        if not MIN_PORT <= self.port <= MAX_PORT:
            raise InvalidValueError(f"port must be from {MIN_PORT} to {MAX_PORT}, got {self.port}")

    @classmethod
    def parse(cls, text: str) -> Self:
        host_text, separator, port_text = text.strip().rpartition(":")
        if not separator or not port_text.isdigit():
            raise InvalidValueError(f"expected ip:port, got {text!r}")
        try:
            address = ip_address(host_text)
        except ValueError as error:
            raise InvalidValueError(f"not an IP address: {host_text!r}") from error
        if not isinstance(address, IPv4Address):
            raise InvalidValueError(f"only IPv4 addresses are supported, got {host_text!r}")
        return cls(ip=address, port=int(port_text))

    @classmethod
    def parse_list(cls, text: str) -> tuple[Self, ...]:
        addresses: dict[str, Self] = {}
        for part in text.split(","):
            if part.strip():
                address = cls.parse(part)
                addresses[str(address)] = address
        return tuple(addresses.values())

    @override
    def __str__(self) -> str:
        return f"{self.ip}:{self.port}"
