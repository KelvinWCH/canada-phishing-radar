from datetime import UTC, datetime, timedelta

import pytest

from phishing_radar.vpn.jobs.tunnel_rate_meter import TunnelRateMeter
from tests.fakes.fake_meters import FakeTunnelMeter

START = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


def test_the_first_reading_has_no_rate_and_the_second_averages_since_it() -> None:
    meter = TunnelRateMeter(FakeTunnelMeter([1_000_000, 1_000_000 + 75_000_000]))

    first = meter.measure_mbps(START)
    second = meter.measure_mbps(START + timedelta(seconds=120))

    assert first is None
    assert second == pytest.approx(5.0)


def test_a_restarted_tunnel_counter_gives_no_rate_until_the_next_reading() -> None:
    meter = TunnelRateMeter(FakeTunnelMeter([900_000_000, 1_000, 2_501_000]))

    meter.measure_mbps(START)
    after_restart = meter.measure_mbps(START + timedelta(seconds=60))
    next_rate = meter.measure_mbps(START + timedelta(seconds=120))

    assert after_restart is None
    assert next_rate == pytest.approx(0.33333, rel=1e-3)


def test_no_tunnel_gives_no_rate() -> None:
    meter = TunnelRateMeter(FakeTunnelMeter([None]))

    assert meter.measure_mbps(START) is None
    assert meter.measure_mbps(START + timedelta(seconds=60)) is None
