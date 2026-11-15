from dataclasses import dataclass
from datetime import datetime

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc


def minute_start_of(moment: datetime) -> datetime:
    """The start of the minute ``moment`` falls in."""
    return moment.replace(second=0, microsecond=0)


@dataclass(frozen=True, slots=True, kw_only=True)
class CertificateStreamMinute:
    """How many certificates arrived in one minute, and how many of them named a candidate."""

    minute_start: datetime
    certificate_count: int
    candidate_certificate_count: int

    def __post_init__(self) -> None:
        require_utc(self.minute_start, field_name="minute_start")
        if self.minute_start.second or self.minute_start.microsecond:
            raise InvalidValueError("minute_start must be the start of a minute")
        if self.certificate_count < 0 or self.candidate_certificate_count < 0:
            raise InvalidValueError("counts can't be negative")
        if self.candidate_certificate_count > self.certificate_count:
            raise InvalidValueError("more candidate certificates than certificates")
