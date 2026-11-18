from collections import deque
from datetime import datetime, timedelta

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import ConfigurationError, RateLimitedError


class RequestBudget:
    """Allows at most ``max_request_count`` requests in any ``window_seconds``, and can pause for a while."""

    def __init__(self, clock: Clock, *, max_request_count: int, window_seconds: float) -> None:
        if max_request_count < 1:
            raise ConfigurationError("a request budget needs room for at least one request")
        if window_seconds <= 0:
            raise ConfigurationError("a request budget's window must be longer than zero")
        self._clock = clock
        self._max_request_count = max_request_count
        self._window = timedelta(seconds=window_seconds)
        self._request_times: deque[datetime] = deque()
        self._paused_until: datetime | None = None

    def spend(self) -> None:
        now = self._clock.now()
        if self._paused_until is not None and now < self._paused_until:
            raise RateLimitedError(f"paused until {self._paused_until.isoformat()} after a rate limit")
        while self._request_times and now - self._request_times[0] >= self._window:
            self._request_times.popleft()
        if len(self._request_times) >= self._max_request_count:
            raise RateLimitedError(f"request budget of {self._max_request_count} is spent for this window")
        self._request_times.append(now)

    def pause(self, seconds: float) -> None:
        self._paused_until = self._clock.now() + timedelta(seconds=seconds)
