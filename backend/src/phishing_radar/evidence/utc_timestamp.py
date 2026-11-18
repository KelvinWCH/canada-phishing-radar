from datetime import UTC, datetime

from phishing_radar.common.models.errors import InvalidValueError


def parse_utc_timestamp(text: str) -> datetime:
    """An ISO 8601 timestamp with an explicit offset (``Z`` or ``+00:00``), converted to UTC."""
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as error:
        raise InvalidValueError("timestamp is not ISO 8601") from error
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise InvalidValueError("timestamp has no UTC offset")
    try:
        return moment.astimezone(UTC)
    except OverflowError as error:
        raise InvalidValueError("timestamp is out of range in UTC") from error


def format_utc_timestamp(moment: datetime) -> str:
    """``moment`` in UTC to the second, with a ``Z``: ``2026-12-09T05:00:00Z``."""
    return moment.astimezone(UTC).replace(microsecond=0, tzinfo=None).isoformat() + "Z"
