import ipaddress

import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, RateLimitedError
from phishing_radar.evidence.request_pacer import RequestPacer
from tests.fakes.fake_clock import FakeClock

HOST = DomainName("rdap.example.com")
OTHER_HOST = ipaddress.ip_address("192.0.2.1")


class Sleeper:
    """Records sleeps and moves the fake clock forward by each one."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.slept_seconds: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.slept_seconds.append(seconds)
        self.clock.advance(seconds)


def test_wait_for_turn_sleeps_only_for_the_rest_of_the_interval_per_host() -> None:
    clock = FakeClock()
    sleeper = Sleeper(clock)
    pacer = RequestPacer(clock, sleeper.sleep, min_interval_seconds=1.0)

    pacer.wait_for_turn(HOST)
    pacer.wait_for_turn(OTHER_HOST)
    clock.advance(0.4)
    pacer.wait_for_turn(HOST)
    pacer.wait_for_turn(HOST)

    assert sleeper.slept_seconds == [pytest.approx(0.6), pytest.approx(1.0)]


def test_wait_for_turn_raises_while_a_host_is_paused() -> None:
    clock = FakeClock()
    sleeper = Sleeper(clock)
    pacer = RequestPacer(clock, sleeper.sleep, min_interval_seconds=1.0)

    pacer.pause(HOST, seconds=30)
    with pytest.raises(RateLimitedError):
        pacer.wait_for_turn(HOST)
    pacer.wait_for_turn(OTHER_HOST)

    clock.advance(30)
    pacer.wait_for_turn(HOST)
    assert sleeper.slept_seconds == []


def test_pacer_rejects_a_negative_interval() -> None:
    clock = FakeClock()
    with pytest.raises(ConfigurationError):
        RequestPacer(clock, Sleeper(clock).sleep, min_interval_seconds=-1)
