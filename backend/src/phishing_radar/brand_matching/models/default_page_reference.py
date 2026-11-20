from dataclasses import dataclass
from datetime import date
from typing import Final

from phishing_radar.brand_matching.models.brand_reference import CAPTURE_SOURCE_PREFIX, MAX_SHOWS_LENGTH
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.evidence.models.evidence import CaptureId, parse_capture_id

MAX_PRODUCT_NAME_LENGTH: Final = 40
UNMATCHED_DEFAULT_PAGE_KINDS: Final = frozenset({DefaultPageKind.SHARED_SIGN_IN})


@dataclass(frozen=True, slots=True, kw_only=True)
class DefaultPageReference:
    """A sandbox capture, checked by hand, that shows a default page, and which one."""

    capture_id: CaptureId
    default_page: DefaultPage
    shows: str
    checked_on: date

    def __post_init__(self) -> None:
        parse_capture_id(self.capture_id)
        if self.default_page.kind in UNMATCHED_DEFAULT_PAGE_KINDS:
            raise InvalidValueError(
                f"default pages of kind {self.default_page.kind.value!r} are not compared by their look"
            )
        product_name = self.default_page.product_name
        if product_name is not None and not 1 <= len(product_name.strip()) <= MAX_PRODUCT_NAME_LENGTH:
            raise InvalidValueError(
                f"a default page's product name has 1 to {MAX_PRODUCT_NAME_LENGTH} characters"
            )
        if not 1 <= len(self.shows.strip()) <= MAX_SHOWS_LENGTH:
            raise InvalidValueError(
                f"a default page reference says what it shows in 1 to {MAX_SHOWS_LENGTH} characters"
            )

    @property
    def source(self) -> str:
        return f"{CAPTURE_SOURCE_PREFIX}{self.capture_id}"
