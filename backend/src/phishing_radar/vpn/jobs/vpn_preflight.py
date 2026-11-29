import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.vpn.interfaces.network_probe import NetworkProbe
from phishing_radar.vpn.interfaces.tunnel_control import TunnelControl
from phishing_radar.vpn.models.preflight_report import MAX_DETAIL_LENGTH, PreflightCheck, PreflightReport
from phishing_radar.vpn.models.socket_address import SocketAddress
from phishing_radar.vpn.models.vpn_exit import TunnelState, VpnExit

MULLVAD_DNS_IP: Final = "10.64.0.1"
DNS_TEST_NAME: Final = DomainName.parse("example.com")
KILL_SWITCH_DNS_TEST_NAME: Final = DomainName.parse("example.net")
POLL_INTERVAL_SECONDS: Final = 1.0

TUNNEL_CHECK_NAME: Final = "Tunnel up"
EXIT_CHECK_NAME: Final = "Mullvad exit"
DNS_CHECK_NAME: Final = "DNS through the tunnel"
KILL_SWITCH_CHECK_NAME: Final = "Kill switch"
ISOLATION_CHECK_NAME: Final = "LAN and host unreachable"

_LOGGER: Final = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class VpnPreflightSettings:
    """What the VPN preflight checks against."""

    tunnel_interface_name: str
    forbidden_addresses: tuple[SocketAddress, ...]
    state_timeout_seconds: float = 30.0


class VpnPreflight:
    """Checks the tunnel, the exit, DNS, the kill switch and LAN isolation, and reports every result."""

    def __init__(
        self,
        *,
        probe: NetworkProbe,
        tunnel_control: TunnelControl,
        clock: Clock,
        settings: VpnPreflightSettings,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._probe = probe
        self._tunnel_control = tunnel_control
        self._clock = clock
        self._tunnel_interface_name = settings.tunnel_interface_name
        self._forbidden_addresses = settings.forbidden_addresses
        self._poll_count = max(1, round(settings.state_timeout_seconds / POLL_INTERVAL_SECONDS))
        self._sleep = sleep

    def run(self) -> PreflightReport:
        self._tunnel_control.request_state(TunnelState.UP)
        self._wait_for_state(TunnelState.UP)
        mullvad_exit, exit_check = self._check_exit()
        checks = (
            self._check_tunnel(),
            exit_check,
            self._check_dns(),
            self._check_kill_switch(),
            self._check_isolation(),
        )
        return PreflightReport(
            checked_at=self._clock.now(),
            checks=checks,
            exit_city=mullvad_exit.city if mullvad_exit else None,
            exit_country=mullvad_exit.country if mullvad_exit else None,
            exit_ip=mullvad_exit.ip if mullvad_exit else None,
        )

    def _check_tunnel(self) -> PreflightCheck:
        is_interface_up = self._probe.is_interface_up(self._tunnel_interface_name)
        is_reported_up = self._tunnel_control.find_state() is TunnelState.UP
        if is_interface_up and is_reported_up:
            return _passed(TUNNEL_CHECK_NAME, f"{self._tunnel_interface_name} is up")
        if not is_interface_up:
            return _failed(TUNNEL_CHECK_NAME, f"{self._tunnel_interface_name} is missing or down")
        return _failed(TUNNEL_CHECK_NAME, "the VPN sidecar does not report the tunnel as up")

    def _check_exit(self) -> tuple[VpnExit | None, PreflightCheck]:
        try:
            vpn_exit = self._probe.find_exit()
        except SourceUnavailableError as error:
            _LOGGER.warning("Mullvad's connection check failed: %s", error)
            return None, _failed(EXIT_CHECK_NAME, "Mullvad's connection check did not answer")
        if not vpn_exit.is_mullvad:
            return None, _failed(EXIT_CHECK_NAME, "traffic does not leave through Mullvad")
        return vpn_exit, _passed(EXIT_CHECK_NAME, vpn_exit.place_name)

    def _check_dns(self) -> PreflightCheck:
        settings = self._probe.find_resolver_settings()
        upstream_ips = settings.effective_upstream_ips
        problems: list[str] = []
        if not upstream_ips or set(upstream_ips) != {MULLVAD_DNS_IP}:
            _LOGGER.error("DNS lookups go to %s", ", ".join(upstream_ips) or "no resolver")
            problems.append("lookups don't go only to Mullvad's resolver")
        if settings.search_domains:
            problems.append("search domains are set")
        if not self._probe.resolves(DNS_TEST_NAME):
            problems.append(f"{DNS_TEST_NAME} did not resolve")
        if problems:
            return _failed(DNS_CHECK_NAME, "; ".join(problems))
        return _passed(DNS_CHECK_NAME, f"Mullvad resolver {MULLVAD_DNS_IP} only")

    def _check_kill_switch(self) -> PreflightCheck:
        leaks: list[str] = []
        try:
            self._tunnel_control.request_state(TunnelState.DOWN)
            if not self._wait_for_state(TunnelState.DOWN):
                return _failed(KILL_SWITCH_CHECK_NAME, "the tunnel did not go down when asked")
            if self._probe.has_https_egress():
                leaks.append("HTTPS")
            if self._probe.resolves(KILL_SWITCH_DNS_TEST_NAME):
                leaks.append("DNS")
            stayed_down = self._tunnel_control.find_state() is TunnelState.DOWN
        finally:
            self._tunnel_control.request_state(TunnelState.UP)
        if not self._wait_for_state(TunnelState.UP):
            return _failed(KILL_SWITCH_CHECK_NAME, "the tunnel did not come back up")
        if leaks:
            return _failed(KILL_SWITCH_CHECK_NAME, f"traffic left with the tunnel down: {', '.join(leaks)}")
        if not stayed_down:
            return _failed(KILL_SWITCH_CHECK_NAME, "the tunnel came back during the test")
        if not self._wait_for_egress():
            return _failed(KILL_SWITCH_CHECK_NAME, "traffic did not flow again after the tunnel came back")
        return _passed(KILL_SWITCH_CHECK_NAME, "nothing left with the tunnel down; restored after")

    def _check_isolation(self) -> PreflightCheck:
        if not self._forbidden_addresses:
            return _failed(ISOLATION_CHECK_NAME, "no addresses configured to test")
        reachable = self._probe.find_reachable(self._forbidden_addresses)
        if reachable:
            _LOGGER.error("reachable from the tunnel: %s", ", ".join(str(address) for address in reachable))
            return _failed(
                ISOLATION_CHECK_NAME,
                f"{len(reachable)} of {len(self._forbidden_addresses)} addresses answered (see the log)",
            )
        return _passed(ISOLATION_CHECK_NAME, f"{len(self._forbidden_addresses)} addresses blocked")

    def _wait_for_state(self, wanted: TunnelState) -> bool:
        for attempt in range(self._poll_count):
            if self._tunnel_control.find_state() is wanted:
                return True
            if attempt < self._poll_count - 1:
                self._sleep(POLL_INTERVAL_SECONDS)
        return False

    def _wait_for_egress(self) -> bool:
        for attempt in range(self._poll_count):
            if self._probe.has_https_egress():
                return True
            if attempt < self._poll_count - 1:
                self._sleep(POLL_INTERVAL_SECONDS)
        return False


def _passed(name: str, detail: str) -> PreflightCheck:
    return PreflightCheck(name=name, passed=True, detail=detail[:MAX_DETAIL_LENGTH])


def _failed(name: str, detail: str) -> PreflightCheck:
    return PreflightCheck(name=name, passed=False, detail=detail[:MAX_DETAIL_LENGTH])
