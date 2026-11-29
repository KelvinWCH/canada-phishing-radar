import pytest

from phishing_radar.vpn.jobs.vpn_preflight import (
    DNS_CHECK_NAME,
    EXIT_CHECK_NAME,
    ISOLATION_CHECK_NAME,
    KILL_SWITCH_CHECK_NAME,
    TUNNEL_CHECK_NAME,
    VpnPreflight,
    VpnPreflightSettings,
)
from phishing_radar.vpn.models.resolver_settings import ResolverSettings
from phishing_radar.vpn.models.socket_address import SocketAddress
from phishing_radar.vpn.models.vpn_exit import TunnelState, VpnExit
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_network_probe import MULLVAD_EXIT, FakeNetworkProbe
from tests.fakes.fake_tunnel_control import FakeTunnelControl

FORBIDDEN = SocketAddress.parse_list("192.0.2.1:80,192.0.2.3:22,198.51.100.1:22")


def build_preflight(
    tunnel_control: FakeTunnelControl,
    probe: FakeNetworkProbe,
    forbidden: tuple[SocketAddress, ...] = FORBIDDEN,
) -> VpnPreflight:
    return VpnPreflight(
        probe=probe,
        tunnel_control=tunnel_control,
        clock=FakeClock(),
        settings=VpnPreflightSettings(
            tunnel_interface_name="wg0", forbidden_addresses=forbidden, state_timeout_seconds=3
        ),
        sleep=lambda _seconds: None,
    )


def run_checks(
    tunnel_control: FakeTunnelControl | None = None, probe: FakeNetworkProbe | None = None
) -> dict[str, tuple[bool, str | None]]:
    control = tunnel_control or FakeTunnelControl()
    network = probe or FakeNetworkProbe(control)
    report = build_preflight(control, network).run()
    return {check.name: (check.passed, check.detail) for check in report.checks}


def test_a_healthy_namespace_passes_every_check_and_reports_the_exit() -> None:
    control = FakeTunnelControl()
    report = build_preflight(control, FakeNetworkProbe(control)).run()

    assert report.passed
    assert [check.name for check in report.checks] == [
        TUNNEL_CHECK_NAME,
        EXIT_CHECK_NAME,
        DNS_CHECK_NAME,
        KILL_SWITCH_CHECK_NAME,
        ISOLATION_CHECK_NAME,
    ]
    assert (report.exit_city, report.exit_country, report.exit_ip) == ("Montreal", "Canada", MULLVAD_EXIT.ip)


def test_the_kill_switch_test_takes_the_tunnel_down_and_always_brings_it_back() -> None:
    control = FakeTunnelControl()
    build_preflight(control, FakeNetworkProbe(control)).run()

    assert TunnelState.DOWN in control.requests
    assert control.requests[-1] is TunnelState.UP
    assert control.state is TunnelState.UP


def test_a_tunnel_left_down_by_an_interrupted_run_is_brought_back_first() -> None:
    control = FakeTunnelControl(state=TunnelState.DOWN)
    report = build_preflight(control, FakeNetworkProbe(control)).run()

    assert control.requests[0] is TunnelState.UP
    assert report.passed


def test_https_leaking_with_the_tunnel_down_fails_the_kill_switch_check() -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    probe.leaks_https_when_down = True

    passed, detail = run_checks(control, probe)[KILL_SWITCH_CHECK_NAME]

    assert not passed
    assert detail == "traffic left with the tunnel down: HTTPS"


def test_dns_leaking_with_the_tunnel_down_fails_the_kill_switch_check() -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    probe.leaks_dns_when_down = True

    passed, detail = run_checks(control, probe)[KILL_SWITCH_CHECK_NAME]

    assert not passed
    assert detail == "traffic left with the tunnel down: DNS"


def test_a_tunnel_that_ignores_the_down_request_fails_closed() -> None:
    control = FakeTunnelControl()
    control.ignores_down_requests = True

    passed, detail = run_checks(control)[KILL_SWITCH_CHECK_NAME]

    assert not passed
    assert detail == "the tunnel did not go down when asked"


def test_a_tunnel_that_does_not_come_back_fails_the_kill_switch_and_the_report() -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    preflight = build_preflight(control, probe)
    control.ignores_up_requests = True

    report = preflight.run()

    kill_switch = next(check for check in report.checks if check.name == KILL_SWITCH_CHECK_NAME)
    assert not kill_switch.passed
    assert kill_switch.detail == "the tunnel did not come back up"
    assert not report.passed


def test_a_missing_tunnel_interface_fails_the_tunnel_check() -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    probe.up_interface_names = set()

    passed, detail = run_checks(control, probe)[TUNNEL_CHECK_NAME]

    assert not passed
    assert detail == "wg0 is missing or down"


def test_an_exit_outside_mullvad_fails_the_exit_check_and_is_not_recorded() -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    probe.vpn_exit = VpnExit(
        ip=MULLVAD_EXIT.ip, is_mullvad=False, city="Hometown", country="Canada", relay_hostname=None
    )

    report = build_preflight(control, probe).run()

    exit_check = next(check for check in report.checks if check.name == EXIT_CHECK_NAME)
    assert not exit_check.passed
    assert exit_check.detail == "traffic does not leave through Mullvad"
    assert (report.exit_city, report.exit_country, report.exit_ip) == (None, None, None)


def test_an_unreachable_connection_check_fails_the_exit_check_and_leaves_the_exit_empty() -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    probe.vpn_exit = None

    report = build_preflight(control, probe).run()

    exit_check = next(check for check in report.checks if check.name == EXIT_CHECK_NAME)
    assert not report.passed
    assert exit_check.detail == "Mullvad's connection check did not answer"
    assert report.exit_ip is None
    assert report.exit_city is None


def test_dns_that_reaches_the_host_resolver_fails_the_dns_check_and_logs_where(
    caplog: pytest.LogCaptureFixture,
) -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    probe.resolver_settings = ResolverSettings(
        nameserver_ips=("127.0.0.11",), upstream_ips=("host(127.0.0.53)",), search_domains=()
    )

    passed, detail = run_checks(control, probe)[DNS_CHECK_NAME]

    assert not passed
    assert detail == "lookups don't go only to Mullvad's resolver"
    assert "host(127.0.0.53)" in caplog.text


def test_search_domains_fail_the_dns_check() -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    probe.resolver_settings = ResolverSettings(
        nameserver_ips=("10.64.0.1",), upstream_ips=(), search_domains=("lan.test",)
    )

    passed, detail = run_checks(control, probe)[DNS_CHECK_NAME]

    assert not passed
    assert detail == "search domains are set"


def test_a_reachable_lan_address_fails_the_isolation_check_and_is_named_only_in_the_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    probe.reachable_addresses = {FORBIDDEN[1]}

    passed, detail = run_checks(control, probe)[ISOLATION_CHECK_NAME]

    assert not passed
    assert detail == "1 of 3 addresses answered (see the log)"
    assert "192.0.2.3:22" in caplog.text


def test_every_forbidden_address_is_probed() -> None:
    control = FakeTunnelControl()
    probe = FakeNetworkProbe(control)
    build_preflight(control, probe).run()

    assert probe.probed_addresses == list(FORBIDDEN)


def test_an_empty_address_list_fails_the_isolation_check_instead_of_passing_vacuously() -> None:
    control = FakeTunnelControl()
    report = build_preflight(control, FakeNetworkProbe(control), forbidden=()).run()

    isolation = next(check for check in report.checks if check.name == ISOLATION_CHECK_NAME)
    assert not isolation.passed
    assert not report.passed
