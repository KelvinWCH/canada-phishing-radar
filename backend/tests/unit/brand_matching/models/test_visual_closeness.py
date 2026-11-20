import dataclasses

import pytest

from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.models.visual_closeness import (
    BrandCloseness,
    DefaultPageCloseness,
    VisualCloseness,
)
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.models.evidence import VisualBrandMatch
from tests.fakes.visual_closeness_examples import (
    DEFAULT_PAGE_SOURCE,
    EXAMPLE_THRESHOLDS,
    PARKING_PAGE,
    closeness_at,
)

EXAMPLE_BANK = BrandId("example-bank")


@pytest.mark.parametrize(
    ("similarities", "is_match"),
    [
        pytest.param((0.80, 0.10, 0.50), True, id="clears-every-threshold"),
        pytest.param((0.75, 0.10, 0.60), True, id="exactly-at-the-thresholds"),
        pytest.param((0.74, 0.10, 0.10), False, id="not-similar-enough"),
        pytest.param((0.90, 0.10, 0.76), False, id="too-close-to-an-ordinary-page"),
        pytest.param((0.90, 0.83, 0.10), False, id="too-close-to-another-brand"),
    ],
)
def test_a_match_must_clear_every_threshold(
    similarities: tuple[float, float, float], *, is_match: bool
) -> None:
    similarity, next_brand_similarity, unbranded_similarity = similarities

    closeness = closeness_at(
        similarity,
        next_brand_similarity_ratio=next_brand_similarity,
        unbranded_similarity_ratio=unbranded_similarity,
    )

    assert (closeness.find_match() is not None) is is_match
    assert (similarity >= closeness.required_similarity_ratio - 1e-12) is is_match


@pytest.mark.parametrize(
    ("similarities", "required"),
    [
        pytest.param((0.80, 0.10, 0.50), 0.75, id="the-minimum-similarity"),
        pytest.param((0.80, 0.10, 0.67), 0.82, id="the-closest-ordinary-page-and-its-margin"),
        pytest.param((0.90, 0.85, 0.10), 0.93, id="the-next-brand-and-its-margin"),
    ],
)
def test_the_required_similarity_is_the_highest_cut_off(
    similarities: tuple[float, float, float], required: float
) -> None:
    similarity, next_brand_similarity, unbranded_similarity = similarities

    closeness = closeness_at(
        similarity,
        next_brand_similarity_ratio=next_brand_similarity,
        unbranded_similarity_ratio=unbranded_similarity,
    )

    assert closeness.required_similarity_ratio == pytest.approx(required)


@pytest.mark.parametrize(
    ("unbranded_similarity", "default_page_similarity", "required"),
    [
        pytest.param(0.6, 0.67, 0.82, id="a-closer-default-page"),
        pytest.param(0.67, 0.6, 0.82, id="a-closer-unbranded-page"),
    ],
)
def test_a_brand_must_beat_the_closer_of_the_unbranded_page_and_the_default_page(
    unbranded_similarity: float, default_page_similarity: float, required: float
) -> None:
    closeness = closeness_at(
        0.81,
        unbranded_similarity_ratio=unbranded_similarity,
        default_page_similarity_ratio=default_page_similarity,
    )

    assert closeness.ordinary_similarity_ratio == pytest.approx(0.67)
    assert closeness.required_similarity_ratio == pytest.approx(required)
    assert closeness.find_match() is None


@pytest.mark.parametrize(
    ("similarities", "looks_default"),
    [
        pytest.param((0.40, 0.95), True, id="close-to-a-default-page"),
        pytest.param((0.40, 0.90), True, id="exactly-at-the-cut-off"),
        pytest.param((0.40, 0.89), False, id="not-close-enough"),
        pytest.param((0.93, 0.92), False, id="closer-to-a-brand"),
    ],
)
def test_a_screenshot_looks_like_its_closest_default_page_only_when_close_enough(
    similarities: tuple[float, float], *, looks_default: bool
) -> None:
    brand_similarity, default_page_similarity = similarities

    closeness = closeness_at(
        brand_similarity,
        next_brand_similarity_ratio=0.1,
        default_page_similarity_ratio=default_page_similarity,
    )

    assert closeness.find_match() is None
    assert (closeness.find_default_page() == closeness.default_page) is looks_default
    assert (closeness.find_default_page() is not None) is looks_default


def test_checks_from_before_default_pages_have_none_and_judge_as_before() -> None:
    before = dataclasses.replace(EXAMPLE_THRESHOLDS, min_default_page_similarity=None)
    closeness = dataclasses.replace(closeness_at(0.8), thresholds=before)

    assert closeness.default_page is None
    assert closeness.ordinary_similarity_ratio == 0.5
    assert closeness.find_default_page() is None
    assert closeness.find_match() is not None


def test_a_default_page_needs_its_cut_off() -> None:
    before = dataclasses.replace(EXAMPLE_THRESHOLDS, min_default_page_similarity=None)

    with pytest.raises(InvalidValueError, match="min_default_page_similarity"):
        dataclasses.replace(closeness_at(0.8, default_page_similarity_ratio=0.95), thresholds=before)


@pytest.mark.parametrize(
    ("source", "similarity"),
    [
        pytest.param("a capture", 0.5, id="bad-source"),
        pytest.param(DEFAULT_PAGE_SOURCE, 1.2, id="above-one"),
        pytest.param(DEFAULT_PAGE_SOURCE, float("nan"), id="not-a-number"),
    ],
)
def test_a_default_page_closeness_needs_a_source_and_a_cosine_similarity(
    source: str, similarity: float
) -> None:
    with pytest.raises(InvalidValueError):
        DefaultPageCloseness(source=source, default_page=PARKING_PAGE, similarity_ratio=similarity)


def test_the_match_names_the_closest_brand_with_its_similarity_rounded() -> None:
    assert closeness_at(0.812345).find_match() == VisualBrandMatch(
        brand_id=EXAMPLE_BANK, similarity_ratio=0.8123
    )


def test_a_single_brand_without_ordinary_pages_needs_only_the_minimum_similarity() -> None:
    closeness = VisualCloseness(
        brands=(
            BrandCloseness(brand_id=EXAMPLE_BANK, reference_source="urlscan:own", similarity_ratio=0.76),
        ),
        unbranded_similarity_ratio=None,
        unbranded_source=None,
        thresholds=EXAMPLE_THRESHOLDS,
    )

    assert closeness.next_brand is None
    assert closeness.required_similarity_ratio == 0.75
    assert closeness.find_match() == VisualBrandMatch(brand_id=EXAMPLE_BANK, similarity_ratio=0.76)


def _brand(brand_id: str, similarity: float, source: str = "urlscan:page") -> BrandCloseness:
    return BrandCloseness(brand_id=BrandId(brand_id), reference_source=source, similarity_ratio=similarity)


@pytest.mark.parametrize(
    ("brands", "unbranded", "message"),
    [
        pytest.param((), (0.5, "capture:a"), "at least one brand", id="no-brands"),
        pytest.param(
            (_brand("a", 0.8), _brand("a", 0.7)), (0.5, "capture:a"), "each brand once", id="repeated-brand"
        ),
        pytest.param(
            (_brand("a", 0.7), _brand("b", 0.8)), (0.5, "capture:a"), "closest first", id="out-of-order"
        ),
        pytest.param((_brand("a", 0.8),), (0.5, None), "both its similarity", id="unbranded-half-given"),
        pytest.param((_brand("a", 0.8),), (1.5, "capture:a"), "from -1 to 1", id="unbranded-out-of-range"),
        pytest.param((_brand("a", 0.8),), (0.5, "Capture:A"), "urlscan:<scan id>", id="unbranded-bad-source"),
    ],
)
def test_an_inconsistent_closeness_cannot_exist(
    brands: tuple[BrandCloseness, ...], unbranded: tuple[float | None, str | None], message: str
) -> None:
    similarity, source = unbranded

    with pytest.raises(InvalidValueError, match=message):
        VisualCloseness(
            brands=brands,
            unbranded_similarity_ratio=similarity,
            unbranded_source=source,
            thresholds=EXAMPLE_THRESHOLDS,
        )


@pytest.mark.parametrize(
    ("brand_id", "source", "similarity"),
    [
        pytest.param("", "urlscan:a", 0.5, id="no-brand"),
        pytest.param("a", "a page", 0.5, id="bad-source"),
        pytest.param("a", "urlscan:a", float("nan"), id="not-a-number"),
        pytest.param("a", "urlscan:a", 1.01, id="above-one"),
    ],
)
def test_a_brand_closeness_needs_a_brand_a_source_and_a_cosine_similarity(
    brand_id: str, source: str, similarity: float
) -> None:
    with pytest.raises(InvalidValueError):
        BrandCloseness(brand_id=BrandId(brand_id), reference_source=source, similarity_ratio=similarity)


@pytest.mark.parametrize(
    ("min_similarity", "margin"),
    [
        pytest.param(1.2, 0.1, id="similarity-above-one"),
        pytest.param(-0.1, 0.1, id="negative-similarity"),
        pytest.param(0.75, -0.1, id="negative-margin"),
        pytest.param(0.75, 2.5, id="margin-beyond-any-two-similarities"),
        pytest.param(0.75, float("inf"), id="infinite-margin"),
    ],
)
def test_thresholds_must_be_possible_cut_offs(min_similarity: float, margin: float) -> None:
    with pytest.raises(InvalidValueError):
        MatchThresholds(
            min_similarity=min_similarity, min_margin_over_unbranded=margin, min_margin_over_next_brand=0.08
        )
