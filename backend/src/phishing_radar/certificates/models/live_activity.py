from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import pairwise
from typing import Final

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.certificates.models.certificate_stream_minute import (
    CertificateStreamMinute,
    minute_start_of,
)
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc

LIVE_MINUTE_COUNT: Final = 60
MAX_NEWEST_SIGHTINGS: Final = 20
ONE_MINUTE: Final = timedelta(minutes=1)


@dataclass(frozen=True, slots=True, kw_only=True)
class LiveActivity:
    """Certificates per minute over the last hour, and the newest lookalike sightings."""

    generated_at: datetime
    stream_minutes: tuple[CertificateStreamMinute, ...]
    newest_sightings: tuple[LookalikeSighting, ...]

    def __post_init__(self) -> None:
        require_utc(self.generated_at, field_name="generated_at")
        self._check_minutes()
        self._check_sightings()

    @property
    def current_minute(self) -> CertificateStreamMinute:
        return self.stream_minutes[-1]

    @property
    def finished_minutes(self) -> tuple[CertificateStreamMinute, ...]:
        return self.stream_minutes[:-1]

    def _check_minutes(self) -> None:
        if not 1 <= len(self.stream_minutes) <= LIVE_MINUTE_COUNT:
            raise InvalidValueError(
                f"live activity covers 1 to {LIVE_MINUTE_COUNT} minutes, not {len(self.stream_minutes)}"
            )
        if self.current_minute.minute_start != minute_start_of(self.generated_at):
            raise InvalidValueError("the last minute must be the one generated_at falls in")
        for earlier, later in pairwise(self.stream_minutes):
            if later.minute_start - earlier.minute_start != ONE_MINUTE:
                raise InvalidValueError("live minutes must follow one another, oldest first, none missing")

    def _check_sightings(self) -> None:
        if len(self.newest_sightings) > MAX_NEWEST_SIGHTINGS:
            raise InvalidValueError(f"live activity keeps at most {MAX_NEWEST_SIGHTINGS} sightings")
        if any(
            item.sighting.source is not SightingSource.CERTIFICATE_STREAM for item in self.newest_sightings
        ):
            raise InvalidValueError("live sightings come from the certificate stream only")
        for newer, older in pairwise(self.newest_sightings):
            if newer.sighting.seen_at < older.sighting.seen_at:
                raise InvalidValueError("live sightings must be newest first")
        domain_names = {item.sighting.domain_name for item in self.newest_sightings}
        if len(domain_names) != len(self.newest_sightings):
            raise InvalidValueError("live sightings name each domain name once")
