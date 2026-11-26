import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError

_PUBLIC_SCREENSHOT_KEY_PATTERN: Final = re.compile(r"screenshots/([a-f0-9]{1,64})\.webp")
_SITE_SCREENSHOT_PATH_PATTERN: Final = re.compile(r"screenshots/([a-f0-9]{1,64})\.png")


def is_public_screenshot_key(key: str) -> bool:
    """Whether ``key`` names a screenshot as the public copy carries it, ``screenshots/<hex id>.webp``."""
    return _PUBLIC_SCREENSHOT_KEY_PATTERN.fullmatch(key) is not None


def find_public_screenshot_key(site_path: str) -> str | None:
    """The public key of the LAN site's ``screenshots/<id>.png``, ``screenshots/<id>.webp``; else ``None``."""
    match = _SITE_SCREENSHOT_PATH_PATTERN.fullmatch(site_path)
    return None if match is None else f"screenshots/{match.group(1)}.webp"


def find_site_screenshot_path(key: str) -> str | None:
    """The LAN site's PNG that the public screenshot ``key`` is made from; ``None`` for any other key."""
    match = _PUBLIC_SCREENSHOT_KEY_PATTERN.fullmatch(key)
    return None if match is None else f"screenshots/{match.group(1)}.png"


@dataclass(frozen=True, slots=True, kw_only=True)
class PublicScreenshot:
    """A screenshot the latest publish shows, under its public key, with when the sandbox captured it."""

    key: str
    captured_at: datetime | None

    def __post_init__(self) -> None:
        if not is_public_screenshot_key(self.key):
            raise InvalidValueError(f"{self.key!r} is not screenshots/<hex id>.webp")
        if self.captured_at is not None and self.captured_at.utcoffset() is None:
            raise InvalidValueError("captured_at must be timezone-aware")


def sort_newest_first(screenshots: Iterable[PublicScreenshot]) -> list[PublicScreenshot]:
    """``screenshots`` newest capture first, those with no capture time last, and by key where tied."""
    by_key = sorted(screenshots, key=lambda screenshot: screenshot.key)
    timed = [screenshot for screenshot in by_key if screenshot.captured_at is not None]
    timed.sort(key=_capture_timestamp, reverse=True)
    return timed + [screenshot for screenshot in by_key if screenshot.captured_at is None]


def _capture_timestamp(screenshot: PublicScreenshot) -> float:
    return 0.0 if screenshot.captured_at is None else screenshot.captured_at.timestamp()
