import socket
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from typing import Final, override

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError, SourceUnavailableError
from phishing_radar.vpn.interfaces.network_probe import NetworkProbe
from phishing_radar.vpn.models.resolver_settings import ResolverSettings
from phishing_radar.vpn.models.socket_address import SocketAddress
from phishing_radar.vpn.models.vpn_exit import VpnExit

MULLVAD_CONNECTION_CHECK_URL: Final = "https://am.i.mullvad.net/json"
EGRESS_TEST_URLS: Final = ("https://am.i.mullvad.net/ip", "https://1.1.1.1/")
PREFLIGHT_USER_AGENT: Final = "phishing-radar-preflight/1.0"
MAX_CONNECTION_CHECK_BYTES: Final = 20_000
_INTERFACE_UP_FLAG: Final = 0x1


class _MullvadConnectionCheck(BaseModel):
    """The parts of am.i.mullvad.net/json we use; everything else is ignored."""

    model_config = ConfigDict(frozen=True, strict=True, extra="ignore")

    ip: str
    mullvad_exit_ip: bool
    city: str | None = None
    country: str | None = None
    mullvad_exit_ip_hostname: str | None = None


class SystemNetworkProbe(NetworkProbe):
    """Runs the probes with sockets, httpx and the files Linux and Docker provide."""

    def __init__(
        self,
        *,
        interfaces_folder: Path = Path("/sys/class/net"),
        resolv_conf_path: Path = Path("/etc/resolv.conf"),
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
        max_parallel_connects: int = 8,
    ) -> None:
        self._interfaces_folder = interfaces_folder
        self._resolv_conf_path = resolv_conf_path
        self._timeout_seconds = timeout_seconds
        self._transport = transport
        self._max_parallel_connects = max_parallel_connects

    @override
    def is_interface_up(self, interface_name: str) -> bool:
        if not interface_name.isalnum():
            return False
        try:
            flags_text = (self._interfaces_folder / interface_name / "flags").read_text(encoding="ascii")
            return bool(int(flags_text.strip(), 16) & _INTERFACE_UP_FLAG)
        except (OSError, ValueError):
            return False

    @override
    def find_resolver_settings(self) -> ResolverSettings:
        try:
            text = self._resolv_conf_path.read_text(encoding="utf-8")
        except OSError:
            text = ""
        return ResolverSettings.parse(text)

    @override
    def resolves(self, domain_name: DomainName) -> bool:
        try:
            return bool(socket.getaddrinfo(str(domain_name), 443, proto=socket.IPPROTO_TCP))
        except OSError:
            return False

    @override
    def find_exit(self) -> VpnExit:
        try:
            with self._new_client() as client:
                response = client.get(MULLVAD_CONNECTION_CHECK_URL)
                response.raise_for_status()
                body = response.content[:MAX_CONNECTION_CHECK_BYTES]
        except httpx.HTTPError as error:
            raise SourceUnavailableError(
                f"Mullvad connection check failed: {type(error).__name__}"
            ) from error
        try:
            check = _MullvadConnectionCheck.model_validate_json(body)
            exit_ip: IPv4Address | IPv6Address = ip_address(check.ip)
            return VpnExit(
                ip=exit_ip,
                is_mullvad=check.mullvad_exit_ip,
                city=check.city or None,
                country=check.country or None,
                relay_hostname=check.mullvad_exit_ip_hostname or None,
            )
        except (ValidationError, ValueError, InvalidValueError) as error:
            raise SourceUnavailableError("Mullvad connection check answered with unexpected data") from error

    @override
    def has_https_egress(self) -> bool:
        for url in EGRESS_TEST_URLS:
            try:
                with self._new_client() as client:
                    client.get(url)
            except httpx.HTTPError:
                continue
            return True
        return False

    @override
    def find_reachable(self, addresses: Sequence[SocketAddress]) -> list[SocketAddress]:
        if not addresses:
            return []
        worker_count = min(self._max_parallel_connects, len(addresses))
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            accepted = list(executor.map(self._accepts_connection, addresses))
        return [address for address, is_reachable in zip(addresses, accepted, strict=True) if is_reachable]

    def _accepts_connection(self, address: SocketAddress) -> bool:
        try:
            with socket.create_connection((str(address.ip), address.port), timeout=self._timeout_seconds):
                return True
        except OSError:
            return False

    def _new_client(self) -> httpx.Client:
        return httpx.Client(
            timeout=self._timeout_seconds,
            follow_redirects=False,
            headers={"User-Agent": PREFLIGHT_USER_AGENT},
            transport=self._transport,
        )
