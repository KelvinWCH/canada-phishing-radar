from datetime import UTC, datetime

from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brand_matching.models.visual_closeness import BrandCloseness, VisualCloseness
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.evidence.models.default_page import DefaultPageKind
from phishing_radar.evidence.models.evidence import CaptureId, PageRecord
from phishing_radar.site import contract
from phishing_radar.site.visual_check_record_builder import VisualCheckRecordBuilder
from tests.examples.candidate_examples import make_candidate
from tests.fakes.visual_closeness_examples import (
    EXAMPLE_THRESHOLDS,
    OWN_PAGE_REFERENCE,
    OWN_PAGE_SCAN_ID,
    OWN_PAGE_SOURCE,
    UNBRANDED_SOURCE,
    closeness_at,
)

NOW = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
CANDIDATE = make_candidate("examplebank-login.test", last_seen_at=NOW)
CAPTURE_ID = CaptureId("00000000000000a1")


def _page(capture_id: CaptureId | None = CAPTURE_ID) -> PageRecord:
    return PageRecord(
        candidate_id=CANDIDATE.candidate_id,
        captured_at=NOW,
        title="Sign in",
        final_url=None,
        has_login_form=True,
        capture_id=capture_id,
    )


def _check(closeness: VisualCloseness, resemblance_map: ResemblanceMap | None = None) -> VisualBrandCheck:
    return VisualBrandCheck(
        capture_id=CAPTURE_ID,
        candidate_id=CANDIDATE.candidate_id,
        checked_at=NOW,
        matcher_version="clip-b32-000000000001",
        closeness=closeness,
        resemblance_map=resemblance_map,
    )


def _builder(check: VisualBrandCheck) -> VisualCheckRecordBuilder:
    return VisualCheckRecordBuilder(
        check_by_capture_id={CAPTURE_ID: check}, brand_references=(OWN_PAGE_REFERENCE,)
    )


def test_a_match_is_published_with_the_reference_page_and_what_it_needed() -> None:
    resemblance_map = ResemblanceMap(
        brand_id=BrandId("example-bank"),
        reference_source=OWN_PAGE_SOURCE,
        column_count=2,
        row_count=1,
        similarity_drops=(0.0912345, -0.004),
    )

    record = _builder(_check(closeness_at(0.8123456), resemblance_map)).build(_page())

    assert record == contract.VisualCheckRecord(
        checked_at=NOW,
        matcher_version="clip-b32-000000000001",
        is_match=True,
        brands=[
            contract.BrandClosenessRecord(
                brand_id="example-bank",
                similarity=0.8123,
                reference_page=contract.ReferencePageRecord(
                    shows="Sign-in page",
                    urlscan_result_url=f"https://urlscan.io/result/{OWN_PAGE_SCAN_ID}/",
                ),
            ),
            contract.BrandClosenessRecord(brand_id="maple-trust", similarity=0.4, reference_page=None),
        ],
        other_brand_count=0,
        unbranded_similarity=0.5,
        required_similarity=0.75,
        thresholds=contract.MatchThresholdsRecord(
            min_similarity=0.75,
            min_margin_over_unbranded=0.15,
            min_margin_over_next_brand=0.08,
            min_default_page_similarity=0.9,
        ),
        resemblance_map=contract.ResemblanceMapRecord(
            column_count=2, row_count=1, similarity_drops=[0.0912, -0.004]
        ),
    )


def test_a_near_miss_says_how_similar_the_page_had_to_be() -> None:
    record = _builder(_check(closeness_at(0.78, unbranded_similarity_ratio=0.68))).build(_page())

    assert record is not None
    assert not record.is_match
    assert record.required_similarity == 0.83
    assert record.resemblance_map is None


def test_a_screenshot_that_looks_like_a_default_page_names_its_kind_and_product() -> None:
    record = _builder(_check(closeness_at(0.6, default_page_similarity_ratio=0.9512345))).build(_page())

    assert record is not None
    assert not record.is_match
    assert record.default_page == contract.DefaultPageClosenessRecord(
        kind=DefaultPageKind.PARKED, product_name="ParkLogic", similarity=0.9512, is_match=True
    )
    assert record.unbranded_similarity == 0.5
    assert record.required_similarity == 1.1012


def test_a_default_page_below_the_cut_off_is_listed_but_not_matched() -> None:
    record = _builder(_check(closeness_at(0.6, default_page_similarity_ratio=0.7))).build(_page())

    assert record is not None
    assert record.default_page is not None
    assert not record.default_page.is_match
    assert record.required_similarity == 0.85


def test_a_check_without_default_pages_publishes_none() -> None:
    record = _builder(_check(closeness_at(0.6))).build(_page())

    assert record is not None
    assert record.default_page is None


def test_only_the_closest_five_brands_are_listed_and_the_rest_counted() -> None:
    brands = tuple(
        BrandCloseness(
            brand_id=BrandId(f"brand-{index}"),
            reference_source=f"urlscan:page-{index}",
            similarity_ratio=0.7 - index / 100,
        )
        for index in range(7)
    )
    closeness = VisualCloseness(
        brands=brands,
        unbranded_similarity_ratio=0.5,
        unbranded_source=UNBRANDED_SOURCE,
        thresholds=EXAMPLE_THRESHOLDS,
    )

    record = _builder(_check(closeness)).build(_page())

    assert record is not None
    assert [brand.brand_id for brand in record.brands] == [f"brand-{index}" for index in range(5)]
    assert record.other_brand_count == 2


def test_a_reference_page_is_named_only_for_its_own_brand() -> None:
    stray = VisualCloseness(
        brands=(
            BrandCloseness(
                brand_id=BrandId("maple-trust"), reference_source=OWN_PAGE_SOURCE, similarity_ratio=0.6
            ),
        ),
        unbranded_similarity_ratio=None,
        unbranded_source=None,
        thresholds=EXAMPLE_THRESHOLDS,
    )

    record = _builder(_check(stray)).build(_page())

    assert record is not None
    assert record.brands[0].reference_page is None
    assert record.unbranded_similarity is None


def test_pages_without_a_checked_screenshot_have_no_visual_check() -> None:
    builder = _builder(_check(closeness_at(0.8)))

    assert builder.build(None) is None
    assert builder.build(_page(capture_id=None)) is None
    assert builder.build(_page(capture_id=CaptureId("00000000000000ff"))) is None
