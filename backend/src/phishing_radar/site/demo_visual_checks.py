import dataclasses
import random
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Final

from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.models.visual_closeness import (
    BrandCloseness,
    DefaultPageCloseness,
    VisualCloseness,
)
from phishing_radar.brands.models.brand import Brand
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.site import contract

DEMO_MATCHER_VERSION: Final = "clip-b32-demo"
DEMO_MATCH_THRESHOLDS: Final = MatchThresholds(
    min_similarity=0.75,
    min_margin_over_unbranded=0.15,
    min_margin_over_next_brand=0.08,
    min_default_page_similarity=0.9,
)
DEMO_DEFAULT_PAGES: Final = (
    DefaultPage(kind=DefaultPageKind.PARKED, product_name="ParkLogic"),
    DefaultPage(kind=DefaultPageKind.BROWSER_CHECK, product_name="Cloudflare"),
    DefaultPage(kind=DefaultPageKind.SERVER_DEFAULT, product_name="Apache"),
    DefaultPage(kind=DefaultPageKind.PLACEHOLDER, product_name="Wix"),
)
DEMO_MAP_COLUMN_COUNT: Final = 8
DEMO_MAP_ROW_COUNT: Final = 5
SIMILARITY_DECIMALS: Final = 4
_SALT: Final = 0x5EED
_DEFAULT_PAGE_SALT: Final = 0xD3FA
_CARD_COLUMNS: Final = range(2, 6)
_CARD_ROWS: Final = range(1, 5)
_BRAND_NAME_COLUMNS: Final = range(3)
_REFERENCE_SHOWS: Final = ("Sign-in page", "Home page", "Online banking sign-in page")


def build_demo_visual_check(
    record: contract.CandidateRecord, brands: Sequence[Brand], generated_at: datetime
) -> contract.VisualCheckRecord | None:
    """A check of ``record``'s demo screenshot, or ``None`` when its page has none."""
    page = record.page
    if page is None or page.screenshot is None:
        return None
    generator = random.Random(int(record.candidate_id, 16) ^ _SALT)  # noqa: S311
    similarity = page.brand_match.similarity if page.brand_match is not None else _near_miss(generator)
    closeness = _with_default_page(_closeness(record.brand_id, similarity, brands, generator), record)
    default_page = closeness.default_page
    captured_at = page.captured_at or generated_at
    listed = closeness.brands[: contract.MAX_VISUAL_CHECK_BRANDS]
    return contract.VisualCheckRecord(
        checked_at=min(generated_at, captured_at + timedelta(minutes=generator.randint(2, 14))),
        matcher_version=DEMO_MATCHER_VERSION,
        is_match=closeness.find_match() is not None,
        brands=[_brand_record(brand, generator) for brand in listed],
        other_brand_count=len(closeness.brands) - len(listed),
        unbranded_similarity=closeness.unbranded_similarity_ratio,
        required_similarity=round(closeness.required_similarity_ratio, SIMILARITY_DECIMALS),
        thresholds=contract.MatchThresholdsRecord(
            min_similarity=DEMO_MATCH_THRESHOLDS.min_similarity,
            min_margin_over_unbranded=DEMO_MATCH_THRESHOLDS.min_margin_over_unbranded,
            min_margin_over_next_brand=DEMO_MATCH_THRESHOLDS.min_margin_over_next_brand,
            min_default_page_similarity=DEMO_MATCH_THRESHOLDS.min_default_page_similarity,
        ),
        resemblance_map=_map(generator),
        default_page=None
        if default_page is None
        else contract.DefaultPageClosenessRecord(
            kind=default_page.default_page.kind,
            product_name=default_page.default_page.product_name,
            similarity=default_page.similarity_ratio,
            is_match=closeness.find_default_page() is not None,
        ),
    )


def _with_default_page(closeness: VisualCloseness, record: contract.CandidateRecord) -> VisualCloseness:
    generator = random.Random(int(record.candidate_id, 16) ^ _DEFAULT_PAGE_SALT)  # noqa: S311
    unbranded = closeness.unbranded_similarity_ratio or 0.0
    offset = (
        -generator.uniform(0.01, 0.1)
        if closeness.find_match() is not None
        else generator.uniform(-0.08, 0.04)
    )
    return dataclasses.replace(
        closeness,
        default_page=DefaultPageCloseness(
            source="capture:demo-default",
            default_page=generator.choice(DEMO_DEFAULT_PAGES),
            similarity_ratio=round(unbranded + offset, SIMILARITY_DECIMALS),
        ),
    )


def _near_miss(generator: random.Random) -> float:
    return round(generator.uniform(0.70, 0.745), 3)


def _closeness(
    brand_id: str, similarity: float, brands: Sequence[Brand], generator: random.Random
) -> VisualCloseness:
    others = [brand for brand in brands if brand.id != brand_id]
    generator.shuffle(others)
    next_similarity = similarity - generator.uniform(0.09, 0.16)
    other_similarities = sorted(
        (next_similarity - generator.uniform(0.0, 0.2) for _ in others[1:]), reverse=True
    )
    is_match = similarity >= DEMO_MATCH_THRESHOLDS.min_similarity
    unbranded = similarity - (generator.uniform(0.155, 0.2) if is_match else generator.uniform(0.04, 0.1))
    own_brand = next(brand for brand in brands if brand.id == brand_id)
    return VisualCloseness(
        brands=tuple(
            BrandCloseness(
                brand_id=brand.id,
                reference_source=f"urlscan:demo-{index}",
                similarity_ratio=round(value, SIMILARITY_DECIMALS),
            )
            for index, (brand, value) in enumerate(
                zip([own_brand, *others], [similarity, next_similarity, *other_similarities], strict=True)
            )
        ),
        unbranded_similarity_ratio=round(unbranded, SIMILARITY_DECIMALS),
        unbranded_source="capture:demo",
        thresholds=DEMO_MATCH_THRESHOLDS,
    )


def _brand_record(brand: BrandCloseness, generator: random.Random) -> contract.BrandClosenessRecord:
    scan_number = generator.randint(100, 199)
    return contract.BrandClosenessRecord(
        brand_id=brand.brand_id,
        similarity=brand.similarity_ratio,
        reference_page=contract.ReferencePageRecord(
            shows=generator.choice(_REFERENCE_SHOWS),
            urlscan_result_url=f"https://urlscan.io/result/00000000-0000-4000-8000-000000000{scan_number}/",
        ),
    )


def _map(generator: random.Random) -> contract.ResemblanceMapRecord:
    drops: list[float] = []
    for row in range(DEMO_MAP_ROW_COUNT):
        for column in range(DEMO_MAP_COLUMN_COUNT):
            if row == 0:
                base = 0.045 if column in _BRAND_NAME_COLUMNS else 0.018
            elif row in _CARD_ROWS and column in _CARD_COLUMNS:
                base = 0.05 + (0.03 if row in (2, 3) else 0.0)
            else:
                base = 0.0
            drops.append(round(base + generator.uniform(-0.006, 0.006), SIMILARITY_DECIMALS))
    return contract.ResemblanceMapRecord(
        column_count=DEMO_MAP_COLUMN_COUNT, row_count=DEMO_MAP_ROW_COUNT, similarity_drops=drops
    )
