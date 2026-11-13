from datetime import datetime, timedelta

from phishing_radar.common.models.errors import InvalidValueError

_ZERO_OFFSET = timedelta(0)


def require_utc(moment: datetime, *, field_name: str) -> datetime:
    """Return ``moment`` unchanged when it is timezone-aware UTC, and raise otherwise."""
    if moment.tzinfo is None or moment.utcoffset() != _ZERO_OFFSET:
        raise InvalidValueError(f"{field_name} must be a timezone-aware UTC datetime, got {moment!r}")
    return moment


def require_ratio(value: float, *, field_name: str) -> float:
    """Return ``value`` unchanged when it is a finite number from 0 to 1, and raise otherwise."""
    if not 0.0 <= value <= 1.0:
        raise InvalidValueError(f"{field_name} must be between 0 and 1, got {value!r}")
    return value
