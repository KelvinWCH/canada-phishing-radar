from collections.abc import Callable
from datetime import datetime, timedelta

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import ConfigurationError, RateLimitedError
from phishing_radar.common.models.url import Host


class RequestPacer:
    """Sleeps when the previous request to the same host was too recent, and pauses rate-limited hosts."""

    def __init__(self, clock: Clock, sleep: Callable[[float], None], *, min_interval_seconds: float) -> None:
        if min_interval_seconds < 0:
            raise ConfigurationError("the minimum interval between requests can't be negative")
        self._clock = clock
        self._sleep = sleep
        self._min_interval = timedelta(seconds=min_interval_seconds)
        self._last_request_at_by_host: dict[Host, datetime] = {}
        self._paused_until_by_host: dict[Host, datetime] = {}

    def wait_for_turn(self, host: Host) -> None:
        paused_until = self._paused_until_by_host.get(host)
        if paused_until is not None and self._clock.now() < paused_until:
            raise RateLimitedError(f"{host} is paused until {paused_until.isoformat()} after a rate limit")
        last_request_at = self._last_request_at_by_host.get(host)
        if last_request_at is not None:
            wait_seconds = (last_request_at + self._min_interval - self._clock.now()).total_seconds()
            if wait_seconds > 0:
                self._sleep(wait_seconds)
        self._last_request_at_by_host[host] = self._clock.now()

    def pause(self, host: Host, *, seconds: float) -> None:
        self._paused_until_by_host[host] = self._clock.now() + timedelta(seconds=seconds)
