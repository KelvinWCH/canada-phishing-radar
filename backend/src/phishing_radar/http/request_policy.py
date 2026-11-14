import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

from phishing_radar.common.models.errors import ConfigurationError

DEFAULT_USER_AGENT: Final = "PhishingRadar/0.1"
_MAX_BACKOFF_EXPONENT: Final = 30
_HOST_NAME_PATTERN: Final = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class RequestPolicy:
    """How long one request may take, how often it is retried and how long to wait between tries."""

    user_agent: str = DEFAULT_USER_AGENT
    connect_timeout_seconds: float = 10.0
    read_timeout_seconds: float = 30.0
    max_download_seconds: float = 300.0
    max_attempt_count: int = 4
    first_retry_delay_seconds: float = 1.0
    max_retry_delay_seconds: float = 30.0
    max_retry_after_seconds: float = 120.0
    redirect_host_names_by_host: Mapping[str, frozenset[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.user_agent.strip() or not self.user_agent.isascii() or not self.user_agent.isprintable():
            raise ConfigurationError("user agent must be printable ASCII text")
        for field_name, seconds in (
            ("connect_timeout_seconds", self.connect_timeout_seconds),
            ("read_timeout_seconds", self.read_timeout_seconds),
            ("max_download_seconds", self.max_download_seconds),
            ("first_retry_delay_seconds", self.first_retry_delay_seconds),
            ("max_retry_delay_seconds", self.max_retry_delay_seconds),
            ("max_retry_after_seconds", self.max_retry_after_seconds),
        ):
            if not math.isfinite(seconds) or seconds <= 0:
                raise ConfigurationError(
                    f"{field_name} must be a positive number of seconds, got {seconds!r}"
                )
        if self.max_attempt_count < 1:
            raise ConfigurationError("max_attempt_count must be at least 1")
        if self.first_retry_delay_seconds > self.max_retry_delay_seconds:
            raise ConfigurationError("first_retry_delay_seconds can't exceed max_retry_delay_seconds")
        for requested_host_name, redirect_host_names in self.redirect_host_names_by_host.items():
            for host_name in {requested_host_name, *redirect_host_names}:
                if _HOST_NAME_PATTERN.fullmatch(host_name) is None:
                    raise ConfigurationError(
                        f"redirect host name must be a lowercase host name, got {host_name!r}"
                    )

    def retry_delay_seconds(self, retry_number: int, *, jitter_ratio: float) -> float:
        exponent = min(max(retry_number - 1, 0), _MAX_BACKOFF_EXPONENT)
        ceiling_seconds = min(self.max_retry_delay_seconds, self.first_retry_delay_seconds * 2.0**exponent)
        bounded_ratio = min(max(jitter_ratio, 0.0), 1.0)
        return ceiling_seconds * (0.5 + 0.5 * bounded_ratio)
