import ipaddress
from collections.abc import Iterable
from importlib import resources
from typing import Final, Self

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import IpAddress

type IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

CLOUDFLARE_RANGES_FILE_NAME: Final = "cloudflare_ip_ranges.txt"
COMMENT_PREFIX: Final = "#"
_DATA_PACKAGE: Final = "phishing_radar.campaigns"


class ContentDeliveryNetworkRanges:
    """A set of IP networks."""

    def __init__(self, networks: Iterable[IpNetwork]) -> None:
        self._networks = tuple(networks)

    @classmethod
    def parse(cls, text: str) -> Self:
        networks: list[IpNetwork] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            entry = line.split(COMMENT_PREFIX, 1)[0].strip()
            if not entry:
                continue
            try:
                networks.append(ipaddress.ip_network(entry, strict=True))
            except ValueError as error:
                raise InvalidValueError(f"line {line_number} is not an IP network in CIDR form") from error
        return cls(networks)

    @classmethod
    def load_cloudflare(cls) -> Self:
        data_file = resources.files(_DATA_PACKAGE).joinpath(CLOUDFLARE_RANGES_FILE_NAME)
        return cls.parse(data_file.read_text(encoding="ascii"))

    @property
    def network_count(self) -> int:
        return len(self._networks)

    def includes(self, ip: IpAddress) -> bool:
        return any(ip.version == network.version and ip in network for network in self._networks)
