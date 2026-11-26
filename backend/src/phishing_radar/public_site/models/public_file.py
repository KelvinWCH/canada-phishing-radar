import hashlib
import re
from dataclasses import dataclass, field
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError

LIVE_ACTIVITY_KEY: Final = "live.json"
MANIFEST_KEY: Final = "manifest.json"
SCREENSHOT_KEY_PREFIX: Final = "screenshots/"
_DATA_FILE_KEY_PATTERN: Final = re.compile(r"[a-z][a-z-]{0,40}\.json")
_SCREENSHOT_KEY_PATTERN: Final = re.compile(r"screenshots/[a-f0-9]{1,64}\.(?:webp|png)")


def is_public_site_key(key: str) -> bool:
    """Whether ``key`` names a file the public copy can hold: a contract JSON file or a sandbox screenshot."""
    return _DATA_FILE_KEY_PATTERN.fullmatch(key) is not None or is_screenshot_key(key)


def is_screenshot_key(key: str) -> bool:
    """Whether ``key`` names a sandbox screenshot, ``screenshots/<hex id>.webp`` or an older upload's PNG."""
    return _SCREENSHOT_KEY_PATTERN.fullmatch(key) is not None


@dataclass(frozen=True, slots=True, kw_only=True)
class PublicFile:
    """One file of the public copy: its key in the bucket, its bytes and the headers it is served with."""

    key: str
    body: bytes = field(repr=False)
    content_type: str
    cache_control: str

    def __post_init__(self) -> None:
        if not is_public_site_key(self.key):
            raise InvalidValueError(f"{self.key!r} is not a public site file name")
        for field_name, value in (("content_type", self.content_type), ("cache_control", self.cache_control)):
            if not value or not value.isascii() or not value.isprintable():
                raise InvalidValueError(f"{field_name} must be printable ASCII text")

    @property
    def md5_hex(self) -> str:
        return hashlib.md5(self.body, usedforsecurity=False).hexdigest()
