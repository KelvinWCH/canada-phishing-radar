from datetime import UTC, datetime, timedelta
from typing import override

from phishing_radar.common.interfaces.clock import Clock

DEFAULT_START = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


class FakeClock(Clock):
    """Returns a fixed UTC time until a test moves it forward."""

    def __init__(self, start: datetime = DEFAULT_START) -> None:
        self._now = start

    @override
    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += timedelta(seconds=seconds)
