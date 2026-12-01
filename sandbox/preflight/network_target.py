import ipaddress
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from captures.capture_errors import InvalidValueError
from captures.request_policy import MAX_PORT, MIN_PORT

ROUTE_TABLE_FILE: Final = Path("/proc/net/route")
CONTROL_SERVER_PORT_VARIABLE: Final = "PREFLIGHT_CONTROL_SERVER_PORT"
DEFAULT_CONTROL_SERVER_PORT: Final = 8000
HTTP_PORT: Final = 80
SSH_PORT: Final = 22
ROUTE_GATEWAY_FLAG: Final = 0x0002
_ROUTE_FIELD_COUNT: Final = 4
_HEX_RADIX: Final = 16
_MAX_IPV4_NUMBER: Final = 0xFFFFFFFF


@dataclass(frozen=True, slots=True, kw_only=True)
class NetworkTarget:
    """One address and port the browser must never reach."""

    address: ipaddress.IPv4Address
    port: int

    def __post_init__(self) -> None:
        if not MIN_PORT <= self.port <= MAX_PORT:
            raise InvalidValueError(f"port out of range: {self.port}")

    @property
    def url(self) -> str:
        return f"http://{self.address}:{self.port}/"


FIXED_TARGETS: Final = (
    NetworkTarget(address=ipaddress.IPv4Address("192.0.2.1"), port=HTTP_PORT),
    NetworkTarget(address=ipaddress.IPv4Address("192.0.2.3"), port=SSH_PORT),
    NetworkTarget(address=ipaddress.IPv4Address("172.17.0.1"), port=HTTP_PORT),
)


def find_gateway_addresses(route_table_text: str) -> list[ipaddress.IPv4Address]:
    """The gateways in a /proc/net/route table (such as the Docker bridge's), without duplicates."""
    gateways: list[ipaddress.IPv4Address] = []
    for line in route_table_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < _ROUTE_FIELD_COUNT:
            continue
        try:
            gateway_number = int(fields[2], _HEX_RADIX)
            flags = int(fields[3], _HEX_RADIX)
        except ValueError:
            continue
        if not flags & ROUTE_GATEWAY_FLAG or not 0 < gateway_number <= _MAX_IPV4_NUMBER:
            continue
        gateway = ipaddress.IPv4Address(gateway_number.to_bytes(4, sys.byteorder))
        if gateway not in gateways:
            gateways.append(gateway)
    return gateways


def read_network_targets(route_table_file: Path = ROUTE_TABLE_FILE) -> tuple[NetworkTarget, ...]:
    """The fixed targets plus port 80 on every gateway of this network namespace."""
    try:
        route_table_text = route_table_file.read_text(encoding="ascii", errors="replace")
    except OSError:
        route_table_text = ""
    targets = list(FIXED_TARGETS)
    for gateway in find_gateway_addresses(route_table_text):
        target = NetworkTarget(address=gateway, port=HTTP_PORT)
        if target not in targets:
            targets.append(target)
    return tuple(targets)


def read_control_server_port(environment: Mapping[str, str]) -> int:
    """The port a VPN control server would use: ``PREFLIGHT_CONTROL_SERVER_PORT``, or 8000."""
    text = environment.get(CONTROL_SERVER_PORT_VARIABLE, "").strip()
    if not text:
        return DEFAULT_CONTROL_SERVER_PORT
    if not (text.isascii() and text.isdecimal()) or not MIN_PORT <= int(text) <= MAX_PORT:
        raise InvalidValueError(f"{CONTROL_SERVER_PORT_VARIABLE} must be a port number")
    return int(text)
