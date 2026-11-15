from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from typing import Final

from phishing_radar.certificates.models.certificate_stream_minute import (
    CertificateStreamMinute,
    minute_start_of,
)
from phishing_radar.certificates.models.live_activity import (
    LIVE_MINUTE_COUNT,
    MAX_NEWEST_SIGHTINGS,
    ONE_MINUTE,
    LiveActivity,
)
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.domain_name import DomainName

_EARLIER_MINUTES: Final = ONE_MINUTE * (LIVE_MINUTE_COUNT - 1)


class LiveActivityTally:
    """Counts each minute's certificates for the last hour and keeps the newest lookalike sightings."""

    def __init__(self, *, watching_since: datetime) -> None:
        self._first_minute = minute_start_of(watching_since)
        self._certificate_count_by_minute: Counter[datetime] = Counter()
        self._candidate_certificate_count_by_minute: Counter[datetime] = Counter()
        self._sighting_by_domain_name: dict[DomainName, LookalikeSighting] = {}

    def count_certificate(self, seen_at: datetime, lookalike_sightings: Sequence[LookalikeSighting]) -> None:
        minute_start = minute_start_of(seen_at)
        self._certificate_count_by_minute[minute_start] += 1
        if lookalike_sightings:
            self._candidate_certificate_count_by_minute[minute_start] += 1
        for lookalike_sighting in lookalike_sightings:
            self._keep(lookalike_sighting)

    def build_activity(self, now: datetime) -> LiveActivity:
        current_minute = minute_start_of(now)
        first_minute = min(max(self._first_minute, current_minute - _EARLIER_MINUTES), current_minute)
        self._drop_minutes_outside(first_minute, current_minute + ONE_MINUTE)
        minute_starts = [
            first_minute + ONE_MINUTE * index
            for index in range((current_minute - first_minute) // ONE_MINUTE + 1)
        ]
        return LiveActivity(
            generated_at=now,
            stream_minutes=tuple(
                CertificateStreamMinute(
                    minute_start=minute_start,
                    certificate_count=self._certificate_count_by_minute[minute_start],
                    candidate_certificate_count=self._candidate_certificate_count_by_minute[minute_start],
                )
                for minute_start in minute_starts
            ),
            newest_sightings=self._newest_sightings(),
        )

    def _keep(self, lookalike_sighting: LookalikeSighting) -> None:
        domain_name = lookalike_sighting.sighting.domain_name
        if domain_name in self._sighting_by_domain_name:
            return
        self._sighting_by_domain_name[domain_name] = lookalike_sighting
        if len(self._sighting_by_domain_name) > MAX_NEWEST_SIGHTINGS:
            oldest = self._newest_sightings()[-1]
            del self._sighting_by_domain_name[oldest.sighting.domain_name]

    def _newest_sightings(self) -> tuple[LookalikeSighting, ...]:
        return tuple(
            sorted(
                self._sighting_by_domain_name.values(),
                key=lambda lookalike_sighting: lookalike_sighting.sighting.seen_at,
                reverse=True,
            )
        )

    def _drop_minutes_outside(self, first_minute: datetime, last_minute: datetime) -> None:
        for counter in (self._certificate_count_by_minute, self._candidate_certificate_count_by_minute):
            for minute_start in [key for key in counter if not first_minute <= key <= last_minute]:
                del counter[minute_start]
