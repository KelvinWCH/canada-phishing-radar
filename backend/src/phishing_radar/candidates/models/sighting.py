from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.common.models.validation import require_utc


class SightingSource(StrEnum):
    """Where a domain name was seen."""

    CERTIFICATE_STREAM = "certificate_stream"
    PHISHUNT = "phishunt"
    OPENPHISH = "openphish"
    PHISHTANK = "phishtank"
    PHISHING_DATABASE = "phishing_database"
    CRT_SH = "crt_sh"
    CERTIFICATE_BACKFILL = "certificate_backfill"


CERTIFICATE_LOG_SOURCES: Final = frozenset(
    {SightingSource.CERTIFICATE_STREAM, SightingSource.CERTIFICATE_BACKFILL}
)


@dataclass(frozen=True, slots=True, kw_only=True)
class Sighting:
    """One time a domain name showed up in a certificate or a phishing feed."""

    domain_name: DomainName
    source: SightingSource
    seen_at: datetime
    url: Url | None = None

    def __post_init__(self) -> None:
        require_utc(self.seen_at, field_name="seen_at")
