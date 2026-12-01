import time
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from typing import override

from captures.capture_errors import InvalidValueError


class Clock(ABC):
    """Tells the wall-clock time (for records) and a monotonic time (for deadlines)."""

    @abstractmethod
    def now(self) -> datetime: ...

    @abstractmethod
    def monotonic_seconds(self) -> float: ...


class SystemClock(Clock):
    """The real clock."""

    @override
    def now(self) -> datetime:
        return datetime.now(tz=UTC)

    @override
    def monotonic_seconds(self) -> float:
        return time.monotonic()


def is_utc(moment: datetime) -> bool:
    """Whether a datetime is timezone-aware and in UTC."""
    return moment.tzinfo is not None and moment.utcoffset() == timedelta(0)


def format_utc_timestamp(moment: datetime) -> str:
    """ISO 8601 in UTC with whole seconds and a ``Z``, the format of the site data contract."""
    if not is_utc(moment):
        raise InvalidValueError("timestamps must be timezone-aware UTC datetimes")
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")
