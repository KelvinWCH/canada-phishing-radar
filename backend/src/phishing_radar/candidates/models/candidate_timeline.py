from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc
from phishing_radar.scoring.models.risk_score import RiskLevel


class TimelineEventKind(StrEnum):
    """What happened."""

    FIRST_SEEN = "first_seen"
    SEEN_BY_ANOTHER_SOURCE = "seen_by_another_source"
    REPORTED_BY_FEED = "reported_by_feed"
    REGISTERED = "registered"
    CERTIFICATE_ISSUED = "certificate_issued"
    PAGE_SCANNED = "page_scanned"
    PAGE_CAPTURED = "page_captured"
    SCORED = "scored"
    RISK_LEVEL_CHANGED = "risk_level_changed"
    NAMED_IN_REGULATOR_WARNING = "named_in_regulator_warning"


@dataclass(frozen=True, slots=True, kw_only=True)
class TimelineEvent:
    """One dated event about a candidate."""

    kind: TimelineEventKind
    occurred_on: date
    occurred_at: datetime | None = None
    source: SightingSource | None = None
    risk_level: RiskLevel | None = None
    model_version: str | None = None
    regulator_warning_id: str | None = None

    def __post_init__(self) -> None:
        if self.occurred_at is not None:
            require_utc(self.occurred_at, field_name="occurred_at")
            if self.occurred_at.date() != self.occurred_on:
                raise InvalidValueError("a timeline event's time must fall on its day")
