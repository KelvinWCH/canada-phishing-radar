from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

_LICENSE_BY_SOURCE_KEY: Final = {
    "phiusiil": "CC BY 4.0",
    "tranco": "Free for research; cite Le Pochat et al., NDSS 2019",
    "phishing_feeds": "Each feed's own terms",
}


class TrainingSource(StrEnum):
    """A dataset that training examples come from."""

    PHIUSIIL = "phiusiil"
    TRANCO = "tranco"
    PHISHING_FEEDS = "phishing_feeds"

    @property
    def license(self) -> str:
        return _LICENSE_BY_SOURCE_KEY[self.value]


@dataclass(frozen=True, slots=True, kw_only=True)
class TrainingExample:
    """One domain name with its label (``is_phishing``) and the dataset it came from."""

    domain_name: DomainName
    is_phishing: bool
    source: TrainingSource


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceReading:
    """The examples read from one dataset, and how many of its rows were skipped and why."""

    source: TrainingSource
    examples: tuple[TrainingExample, ...]
    rows_read: int
    ip_hosts_skipped: int = 0
    unparseable_rows_skipped: int = 0
    host_mismatch_count: int = 0

    def __post_init__(self) -> None:
        counts = (
            self.rows_read,
            self.ip_hosts_skipped,
            self.unparseable_rows_skipped,
            self.host_mismatch_count,
        )
        if min(counts) < 0:
            raise InvalidValueError("row counts can't be negative")
        if any(example.source is not self.source for example in self.examples):
            raise InvalidValueError("every example in a reading must come from its source")
