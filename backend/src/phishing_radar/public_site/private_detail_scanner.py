import re
from collections.abc import Iterable
from ipaddress import IPv4Address
from typing import Final

HOME_NETWORK_ADDRESS: Final = "a home-network or container address"
VPN_NAME: Final = "the VPN's name"
UPLOAD_KEY: Final = "an upload key"
MIN_SECRET_LENGTH: Final = 8
_VPN_NAME_PATTERN: Final = re.compile(r"mullvad|wireguard", re.IGNORECASE)


class PrivateDetailScanner:
    """Finds private details in text the public copy is about to publish."""

    def __init__(self, *, private_addresses: Iterable[IPv4Address], secret_values: Iterable[str]) -> None:
        self._address_patterns = tuple(
            _address_pattern(address) for address in sorted(set(private_addresses))
        )
        self._secret_values = tuple(value for value in secret_values if len(value) >= MIN_SECRET_LENGTH)

    def find_private_details(self, text: str, *, is_about_candidates: bool = False) -> list[str]:
        kinds: list[str] = []
        if not is_about_candidates and any(pattern.search(text) for pattern in self._address_patterns):
            kinds.append(HOME_NETWORK_ADDRESS)
        if _VPN_NAME_PATTERN.search(text):
            kinds.append(VPN_NAME)
        if any(value in text for value in self._secret_values):
            kinds.append(UPLOAD_KEY)
        return kinds


def _address_pattern(address: IPv4Address) -> re.Pattern[str]:
    octets = str(address).split(".")
    shown_octets = octets[:3] if address.is_private else octets
    dot = r"(?:\.|\[\.\])"
    body = dot.join(re.escape(octet) for octet in shown_octets)
    ending = dot if address.is_private else r"(?![0-9])"
    return re.compile(rf"(?<![0-9]){body}{ending}")
