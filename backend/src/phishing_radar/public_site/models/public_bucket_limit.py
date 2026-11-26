from dataclasses import dataclass
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError

DEFAULT_MAX_BUCKET_BYTES: Final = 9_000_000_000
DEFAULT_MAX_SCREENSHOT_COUNT: Final = 50_000


@dataclass(frozen=True, slots=True, kw_only=True)
class PublicBucketLimit:
    """The most bytes the public bucket may hold in all, and the most screenshots it may hold."""

    max_bytes: int = DEFAULT_MAX_BUCKET_BYTES
    max_screenshot_count: int = DEFAULT_MAX_SCREENSHOT_COUNT

    def __post_init__(self) -> None:
        if self.max_bytes <= 0:
            raise InvalidValueError("max_bytes must be positive")
        if self.max_screenshot_count < 0:
            raise InvalidValueError("max_screenshot_count can't be negative")
