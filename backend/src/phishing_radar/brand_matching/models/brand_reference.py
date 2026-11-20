import re
from dataclasses import dataclass
from datetime import date
from typing import Final

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url

URLSCAN_SOURCE_PREFIX: Final = "urlscan:"
CAPTURE_SOURCE_PREFIX: Final = "capture:"
MAX_SHOWS_LENGTH: Final = 120
_SCAN_ID_PATTERN: Final = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@dataclass(frozen=True, slots=True, kw_only=True)
class BrandReference:
    """A screenshot of one of a brand's own pages, from an existing urlscan.io scan, checked by hand."""

    brand_id: BrandId
    urlscan_scan_id: str
    page_url: Url
    shows: str
    checked_on: date

    def __post_init__(self) -> None:
        if not self.brand_id:
            raise InvalidValueError("a brand reference needs a brand id")
        if not _SCAN_ID_PATTERN.fullmatch(self.urlscan_scan_id):
            raise InvalidValueError(f"not a urlscan.io scan id: {self.urlscan_scan_id!r}")
        if not 1 <= len(self.shows.strip()) <= MAX_SHOWS_LENGTH:
            raise InvalidValueError(
                f"a brand reference says what it shows in 1 to {MAX_SHOWS_LENGTH} characters"
            )

    @property
    def source(self) -> str:
        return f"{URLSCAN_SOURCE_PREFIX}{self.urlscan_scan_id}"
