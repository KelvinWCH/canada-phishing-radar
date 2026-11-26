import re
from dataclasses import dataclass
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError

_MD5_HEX_PATTERN: Final = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True, slots=True, kw_only=True)
class BucketObject:
    """An object's key, the MD5 of its body in hex and its size."""

    key: str
    md5_hex: str | None
    size_bytes: int

    def __post_init__(self) -> None:
        if not self.key:
            raise InvalidValueError("a bucket object needs a key")
        if self.md5_hex is not None and _MD5_HEX_PATTERN.fullmatch(self.md5_hex) is None:
            raise InvalidValueError("md5_hex must be 32 lowercase hex characters")
        if self.size_bytes < 0:
            raise InvalidValueError("size_bytes can't be negative")
