import math
from typing import Final

MAX_RATE_LIMIT_PAUSE_SECONDS: Final = 24 * 60 * 60.0


class PhishingRadarError(Exception):
    """Base class for every error this project raises on purpose."""


class InvalidValueError(PhishingRadarError):
    """A value broke a rule, such as a malformed domain name or URL."""


class SourceUnavailableError(PhishingRadarError):
    """An external source could not be reached or answered with an error."""


class RateLimitedError(SourceUnavailableError):
    """An external source asked us to slow down (HTTP 429)."""

    def __init__(self, message: str, *, retry_after_seconds: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_seconds: float | None = None
        if (
            retry_after_seconds is not None
            and math.isfinite(retry_after_seconds)
            and retry_after_seconds >= 0
        ):
            self.retry_after_seconds = retry_after_seconds

    def pause_seconds(self, *, min_seconds: float) -> float:
        return min(max(min_seconds, self.retry_after_seconds or 0.0), MAX_RATE_LIMIT_PAUSE_SECONDS)


class ConfigurationError(PhishingRadarError):
    """A setting is missing or invalid."""
