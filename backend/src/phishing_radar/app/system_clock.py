from datetime import UTC, datetime
from typing import override

from phishing_radar.common.interfaces.clock import Clock


class SystemClock(Clock):
    """Reads the operating system's clock, in UTC."""

    @override
    def now(self) -> datetime:
        return datetime.now(UTC)
