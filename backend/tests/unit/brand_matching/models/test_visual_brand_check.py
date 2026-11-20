from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest

from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brand_matching.models.visual_closeness import VisualCloseness
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import CandidateId, candidate_id_for
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.models.evidence import CaptureId, VisualBrandMatch, parse_capture_id
from tests.fakes.visual_closeness_examples import OWN_PAGE_SOURCE, PARKING_PAGE, closeness_at

CHECKED_AT = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
CAPTURE_ID = parse_capture_id("0123456789abcdef")
CANDIDATE_ID = candidate_id_for(DomainName("examplebank-login.test"))
EXAMPLE_BANK = BrandId("example-bank")


def _check(
    *, closeness: VisualCloseness | None = None, resemblance_map: ResemblanceMap | None = None
) -> VisualBrandCheck:
    return VisualBrandCheck(
        capture_id=CAPTURE_ID,
        candidate_id=CANDIDATE_ID,
        checked_at=CHECKED_AT,
        matcher_version="clip-b32-0a1b2c3d4e5f",
        closeness=closeness_at(0.81) if closeness is None else closeness,
        resemblance_map=resemblance_map,
    )


def _map(*, brand_id: BrandId = EXAMPLE_BANK, reference_source: str = OWN_PAGE_SOURCE) -> ResemblanceMap:
    return ResemblanceMap(
        brand_id=brand_id,
        reference_source=reference_source,
        column_count=2,
        row_count=1,
        similarity_drops=(0.05, -0.01),
    )


def test_a_check_takes_its_match_from_its_closeness() -> None:
    check = _check()

    assert check.matcher_version == "clip-b32-0a1b2c3d4e5f"
    assert check.visual_brand_match == VisualBrandMatch(brand_id=EXAMPLE_BANK, similarity_ratio=0.81)


def test_a_check_without_a_match_means_the_page_resembles_no_brand() -> None:
    assert _check(closeness=closeness_at(0.6)).visual_brand_match is None


def test_a_check_takes_the_default_page_its_screenshot_looks_like_from_its_closeness() -> None:
    check = _check(closeness=closeness_at(0.6, default_page_similarity_ratio=0.95))

    assert check.visual_brand_match is None
    assert check.visual_default_page is not None
    assert check.visual_default_page.default_page == PARKING_PAGE
    assert _check().visual_default_page is None


def test_a_check_may_carry_a_map_drawn_against_its_closest_reference_page() -> None:
    assert _check(resemblance_map=_map()).resemblance_map == _map()


@pytest.mark.parametrize(
    "resemblance_map",
    [
        pytest.param(_map(brand_id=BrandId("maple-trust")), id="another-brand"),
        pytest.param(_map(reference_source="urlscan:other-page"), id="another-page-of-the-brand"),
    ],
)
def test_a_map_against_any_other_page_is_refused(resemblance_map: ResemblanceMap) -> None:
    with pytest.raises(InvalidValueError, match="closest reference page"):
        _check(resemblance_map=resemblance_map)


@pytest.mark.parametrize(
    ("column_count", "row_count", "drops"),
    [
        pytest.param(2, 1, (0.05,), id="too-few-drops"),
        pytest.param(0, 1, (), id="no-columns"),
        pytest.param(33, 1, (0.0,) * 33, id="too-many-columns"),
        pytest.param(2, 1, (0.05, float("nan")), id="not-a-number"),
        pytest.param(2, 1, (0.05, 2.5), id="beyond-any-two-similarities"),
    ],
)
def test_a_map_needs_one_finite_drop_per_cell(
    column_count: int, row_count: int, drops: tuple[float, ...]
) -> None:
    with pytest.raises(InvalidValueError):
        ResemblanceMap(
            brand_id=EXAMPLE_BANK,
            reference_source=OWN_PAGE_SOURCE,
            column_count=column_count,
            row_count=row_count,
            similarity_drops=drops,
        )


@pytest.mark.parametrize("matcher_version", ["", "CLIP", "clip b32", "-clip", "x" * 65, "clip_b32"])
def test_a_matcher_version_must_be_short_lowercase_text(matcher_version: str) -> None:
    with pytest.raises(InvalidValueError, match="matcher version"):
        replace(_check(), matcher_version=matcher_version)


def test_the_check_time_must_be_utc() -> None:
    with pytest.raises(InvalidValueError):
        replace(_check(), checked_at=CHECKED_AT.astimezone(timezone(timedelta(hours=-5))))


def test_the_ids_must_be_well_formed() -> None:
    with pytest.raises(InvalidValueError):
        replace(_check(), capture_id=CaptureId("not-hex"))
    with pytest.raises(InvalidValueError):
        replace(_check(), candidate_id=CandidateId("XYZ"))
