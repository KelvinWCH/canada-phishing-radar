from collections import defaultdict
from collections.abc import Iterable
from datetime import date, datetime, timedelta
from typing import Final

from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute

CONNECTED_WITHIN: Final = timedelta(minutes=10)
RATE_WINDOW: Final = timedelta(minutes=10)
RATE_DECIMALS: Final = 1
_ONE_MINUTE: Final = timedelta(minutes=1)


class CertificateStreamStatistics:
    """What the stream minutes say at the snapshot's time."""

    def __init__(
        self,
        *,
        stream_minutes: Iterable[CertificateStreamMinute],
        certificates: Iterable[Certificate],
        generated_at: datetime,
    ) -> None:
        count_by_minute_start: defaultdict[datetime, int] = defaultdict(int)
        count_by_date: defaultdict[date, int] = defaultdict(int)
        for minute in stream_minutes:
            count_by_minute_start[minute.minute_start] += minute.certificate_count
            count_by_date[minute.minute_start.date()] += minute.certificate_count
        self._count_by_minute_start = dict(count_by_minute_start)
        self._count_by_date = dict(count_by_date)
        self._newest_certificate_seen_at = max(
            (certificate.seen_at for certificate in certificates), default=None
        )
        self._generated_at = generated_at

    def count_on(self, day: date) -> int:
        return self._count_by_date.get(day, 0)

    def count_since(self, moment: datetime) -> int:
        return sum(count for start, count in self._count_by_minute_start.items() if start >= moment)

    def is_connected(self) -> bool:
        since = self._generated_at - CONNECTED_WITHIN
        return any(
            count > 0 and since <= start <= self._generated_at
            for start, count in self._count_by_minute_start.items()
        )

    def find_certificates_per_minute(self) -> float | None:
        since = self._generated_at - RATE_WINDOW
        counts = [
            count
            for start, count in self._count_by_minute_start.items()
            if start >= since and start + _ONE_MINUTE <= self._generated_at
        ]
        if not counts:
            return None
        return round(sum(counts) / len(counts), RATE_DECIMALS)

    def find_last_certificate_at(self) -> datetime | None:
        moments = [
            start + _ONE_MINUTE
            for start, count in self._count_by_minute_start.items()
            if count > 0 and start <= self._generated_at
        ]
        if self._newest_certificate_seen_at is not None:
            moments.append(self._newest_certificate_seen_at)
        if not moments:
            return None
        return min(max(moments), self._generated_at)
