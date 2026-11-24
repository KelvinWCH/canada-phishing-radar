from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Final

from phishing_radar.common.models.validation import require_utc
from phishing_radar.site.contract import WINDOW_DAYS

_ONE_DAY: Final = timedelta(days=1)


@dataclass(frozen=True, slots=True)
class PublishingWindow:
    """The snapshot's UTC time and the 30 UTC dates ending on its date."""

    generated_at: datetime

    def __post_init__(self) -> None:
        require_utc(self.generated_at, field_name="generated_at")

    @property
    def end_date(self) -> date:
        return self.generated_at.date()

    @property
    def start_date(self) -> date:
        return self.end_date - timedelta(days=WINDOW_DAYS - 1)

    @property
    def dates(self) -> list[date]:
        start_date = self.start_date
        return [start_date + timedelta(days=offset) for offset in range(WINDOW_DAYS)]

    @property
    def day_ago(self) -> datetime:
        return self.generated_at - _ONE_DAY

    def includes(self, day: date) -> bool:
        return self.start_date <= day <= self.end_date

    def is_within_last_day(self, moment: datetime) -> bool:
        return moment >= self.day_ago
