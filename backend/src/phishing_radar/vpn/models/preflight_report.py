from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc

MAX_DETAIL_LENGTH: Final = 300


@dataclass(frozen=True, slots=True, kw_only=True)
class PreflightCheck:
    """One safety check and whether it passed."""

    name: str
    passed: bool
    detail: str | None

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise InvalidValueError("check name must not be empty")
        if self.detail is not None and len(self.detail) > MAX_DETAIL_LENGTH:
            raise InvalidValueError(f"check detail is longer than {MAX_DETAIL_LENGTH} characters")


@dataclass(frozen=True, slots=True, kw_only=True)
class PreflightReport:
    """A full preflight run."""

    checked_at: datetime
    checks: tuple[PreflightCheck, ...]
    exit_city: str | None = None
    exit_country: str | None = None
    exit_ip: IPv4Address | IPv6Address | None = None

    def __post_init__(self) -> None:
        require_utc(self.checked_at, field_name="checked_at")

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(check.passed for check in self.checks)
