from dataclasses import dataclass
from datetime import datetime
from typing import Final

from phishing_radar.candidates.models.sighting import CERTIFICATE_LOG_SOURCES, Sighting, SightingSource
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.common.models.validation import require_utc

MAX_TARGET_TEXT_LENGTH = 120
MAX_REPORTED_URL_LENGTH: Final = 8000


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportedUrl:
    """A URL listed by a public phishing feed."""

    url: Url
    source: SightingSource
    seen_at: datetime
    reported_at: datetime | None = None
    target_text: str | None = None

    def __post_init__(self) -> None:
        require_utc(self.seen_at, field_name="seen_at")
        if self.reported_at is not None:
            require_utc(self.reported_at, field_name="reported_at")
        if self.source in CERTIFICATE_LOG_SOURCES:
            raise InvalidValueError("a reported URL comes from a phishing feed, not a certificate log")
        if self.target_text is not None and len(self.target_text) > MAX_TARGET_TEXT_LENGTH:
            raise InvalidValueError(f"target text is longer than {MAX_TARGET_TEXT_LENGTH} characters")

    def to_sighting(self) -> Sighting | None:
        domain_name = self.url.domain_name
        if domain_name is None:
            return None
        return Sighting(domain_name=domain_name, source=self.source, seen_at=self.seen_at, url=self.url)


@dataclass(frozen=True, slots=True, kw_only=True)
class FeedSnapshot:
    """What one phishing feed listed when we fetched it, and how many lines we had to skip."""

    source: SightingSource
    fetched_at: datetime
    reported_urls: tuple[ReportedUrl, ...]
    skipped_line_count: int

    def __post_init__(self) -> None:
        require_utc(self.fetched_at, field_name="fetched_at")
        if self.skipped_line_count < 0:
            raise InvalidValueError("skipped line count can't be negative")
        if any(reported_url.source is not self.source for reported_url in self.reported_urls):
            raise InvalidValueError("every URL in a feed snapshot must come from that feed")
