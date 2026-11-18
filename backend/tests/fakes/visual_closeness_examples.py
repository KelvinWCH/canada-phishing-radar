from datetime import date
from typing import Final

from phishing_radar.brand_matching.models.brand_reference import BrandReference
from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.models.visual_closeness import (
    BrandCloseness,
    DefaultPageCloseness,
    VisualCloseness,
)
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind

EXAMPLE_BANK: Final = BrandId("example-bank")
EXAMPLE_THRESHOLDS: Final = MatchThresholds(
    min_similarity=0.75,
    min_margin_over_unbranded=0.15,
    min_margin_over_next_brand=0.08,
    min_default_page_similarity=0.9,
)
OWN_PAGE_SCAN_ID: Final = "5f0c1d2e-3a4b-4c5d-8e6f-7a8b9c0d1e2f"
OWN_PAGE_SOURCE: Final = f"urlscan:{OWN_PAGE_SCAN_ID}"
OWN_PAGE_REFERENCE: Final = BrandReference(
    brand_id=EXAMPLE_BANK,
    urlscan_scan_id=OWN_PAGE_SCAN_ID,
    page_url=Url.parse("https://online.examplebank.test/sign-in"),
    shows="Sign-in page",
    checked_on=date(2026, 12, 10),
)
UNBRANDED_SOURCE: Final = "capture:0123456789abcdef"
DEFAULT_PAGE_SOURCE: Final = "capture:fedcba9876543210"
PARKING_PAGE: Final = DefaultPage(kind=DefaultPageKind.PARKED, product_name="ParkLogic")


def closeness_at(
    similarity_ratio: float,
    *,
    brand_id: BrandId = EXAMPLE_BANK,
    next_brand_similarity_ratio: float = 0.4,
    unbranded_similarity_ratio: float = 0.5,
    default_page_similarity_ratio: float | None = None,
) -> VisualCloseness:
    """A screenshot ``similarity_ratio`` similar to ``brand_id``'s page, a runner-up and an ordinary page."""
    other_brand_id = BrandId("northwind") if brand_id == "maple-trust" else BrandId("maple-trust")
    return VisualCloseness(
        brands=(
            BrandCloseness(
                brand_id=brand_id, reference_source=OWN_PAGE_SOURCE, similarity_ratio=similarity_ratio
            ),
            BrandCloseness(
                brand_id=other_brand_id,
                reference_source="urlscan:other-page",
                similarity_ratio=next_brand_similarity_ratio,
            ),
        ),
        unbranded_similarity_ratio=unbranded_similarity_ratio,
        unbranded_source=UNBRANDED_SOURCE,
        thresholds=EXAMPLE_THRESHOLDS,
        default_page=None
        if default_page_similarity_ratio is None
        else DefaultPageCloseness(
            source=DEFAULT_PAGE_SOURCE,
            default_page=PARKING_PAGE,
            similarity_ratio=default_page_similarity_ratio,
        ),
    )
