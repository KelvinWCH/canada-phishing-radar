from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError

MAX_PLACE_NAME_LENGTH: Final = 80


class TunnelState(StrEnum):
    """Whether the VPN sidecar's tunnel is up or has been taken down."""

    UP = "up"
    DOWN = "down"


@dataclass(frozen=True, slots=True, kw_only=True)
class VpnExit:
    """The public address our traffic leaves from, and whether it belongs to Mullvad."""

    ip: IPv4Address | IPv6Address
    is_mullvad: bool
    city: str | None
    country: str | None
    relay_hostname: str | None

    def __post_init__(self) -> None:
        for field_name, value in (
            ("city", self.city),
            ("country", self.country),
            ("relay_hostname", self.relay_hostname),
        ):
            if value is not None and not 0 < len(value.strip()) <= MAX_PLACE_NAME_LENGTH:
                raise InvalidValueError(f"{field_name} must be 1 to {MAX_PLACE_NAME_LENGTH} characters")

    @property
    def place_name(self) -> str:
        return ", ".join(part for part in (self.city, self.country) if part) or "unknown place"
