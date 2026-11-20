import math

import numpy as np
import pytest

from phishing_radar.brand_matching.brand_reference_file import (
    BrandReferenceFile,
    DefaultPageEmbedding,
    ReferenceEmbedding,
    UnbrandedEmbedding,
)
from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.models.visual_closeness import BrandCloseness
from phishing_radar.brand_matching.visual_match_rule import VisualMatchRule
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.evidence.models.evidence import VisualBrandMatch

THRESHOLDS = MatchThresholds(
    min_similarity=0.75,
    min_margin_over_unbranded=0.15,
    min_margin_over_next_brand=0.08,
    min_default_page_similarity=0.9,
)
PARKING_PAGE = DefaultPage(kind=DefaultPageKind.PARKED, product_name="ParkLogic")
BOT_CHECK = DefaultPage(kind=DefaultPageKind.BROWSER_CHECK, product_name="Cloudflare")
EXAMPLE_BANK = BrandId("example-bank")
MAPLE_TRUST = BrandId("maple-trust")


def _unit(*values: float) -> tuple[float, ...]:
    length = math.sqrt(sum(value * value for value in values))
    return tuple(value / length for value in values)


def _rule(
    *,
    unbranded: tuple[tuple[float, ...], ...] = ((0.0, 0.0, 0.0, 1.0),),
    default_pages: tuple[tuple[DefaultPage, tuple[float, ...]], ...] = (),
) -> VisualMatchRule:
    return VisualMatchRule(
        BrandReferenceFile(
            schema_version=2,
            matcher_version="clip-b32-000000000000",
            encoder_sha256="0" * 64,
            built_at="2026-12-10T00:00:00+00:00",
            thresholds=THRESHOLDS,
            references=(
                ReferenceEmbedding(brand_id=EXAMPLE_BANK, source="urlscan:a", embedding=(1.0, 0.0, 0.0, 0.0)),
                ReferenceEmbedding(
                    brand_id=EXAMPLE_BANK, source="urlscan:b", embedding=_unit(1.0, 1.0, 0, 0)
                ),
                ReferenceEmbedding(brand_id=MAPLE_TRUST, source="urlscan:c", embedding=(0.0, 0.0, 1.0, 0.0)),
            ),
            unbranded_pages=tuple(
                UnbrandedEmbedding(source=f"capture:{index}", embedding=embedding)
                for index, embedding in enumerate(unbranded)
            ),
            default_pages=tuple(
                DefaultPageEmbedding(
                    source=f"capture:default-{index}",
                    kind=default_page.kind,
                    product_name=default_page.product_name,
                    embedding=embedding,
                )
                for index, (default_page, embedding) in enumerate(default_pages)
            ),
        )
    )


def _embeddings(*rows: tuple[float, ...]) -> np.ndarray[tuple[int, int], np.dtype[np.float32]]:
    return np.array(rows, dtype=np.float32)


def test_a_screenshot_like_one_of_a_brands_pages_matches_that_brand() -> None:
    matches = _rule().match(_embeddings((1.0, 0.0, 0.0, 0.0)))

    assert matches == [VisualBrandMatch(brand_id=EXAMPLE_BANK, similarity_ratio=1.0)]


def test_each_brand_counts_its_closest_reference_page_and_the_closest_brand_comes_first() -> None:
    (closeness,) = _rule().compare(_embeddings(_unit(0.2, 1.0, 0.0, 0.0)))

    closest, other = closeness.brands
    assert (closest.brand_id, closest.reference_source) == (EXAMPLE_BANK, "urlscan:b")
    assert closest.similarity_ratio == pytest.approx(float(np.dot(_unit(0.2, 1.0, 0, 0), _unit(1, 1, 0, 0))))
    assert (other.brand_id, other.reference_source) == (MAPLE_TRUST, "urlscan:c")
    assert other.similarity_ratio == pytest.approx(0.0)


def test_without_default_pages_no_closest_default_page_is_given() -> None:
    (closeness,) = _rule().compare(_embeddings((0.0, 0.0, 0.0, 1.0)))

    assert closeness.default_page is None
    assert closeness.find_default_page() is None


def test_the_closest_default_page_is_named_with_its_kind_and_similarity() -> None:
    rule = _rule(default_pages=((BOT_CHECK, (0.0, 1.0, 0.0, 0.0)), (PARKING_PAGE, (0.0, 0.0, 0.0, 1.0))))

    (closeness,) = rule.compare(_embeddings(_unit(0.0, 0.0, 0.2, 1.0)))

    assert closeness.default_page is not None
    assert closeness.default_page.source == "capture:default-1"
    assert closeness.default_page.default_page == PARKING_PAGE
    assert closeness.default_page.similarity_ratio == pytest.approx(float(_unit(0.0, 0.0, 0.2, 1.0)[3]))
    assert closeness.find_default_page() == closeness.default_page


def test_a_brand_must_beat_the_closest_default_page_as_it_must_an_unbranded_page() -> None:
    screenshot = _unit(1.0, 0.0, 0.0, 0.5)
    without_default_pages = _rule(unbranded=((0.0, 0.0, 1.0, 0.0),))
    with_a_default_page = _rule(
        unbranded=((0.0, 0.0, 1.0, 0.0),), default_pages=((PARKING_PAGE, _unit(0.6, 0.0, 0.0, 1.0)),)
    )

    assert without_default_pages.match(_embeddings(screenshot)) != [None]
    assert with_a_default_page.match(_embeddings(screenshot)) == [None]


def test_the_closest_unbranded_page_is_named_with_its_similarity() -> None:
    (closeness,) = _rule(unbranded=((0.0, 0.0, 0.0, 1.0), _unit(1.0, 0.0, 0.0, 1.0))).compare(
        _embeddings((1.0, 0.0, 0.0, 0.0))
    )

    assert closeness.unbranded_source == "capture:1"
    assert closeness.unbranded_similarity_ratio == pytest.approx(math.sqrt(0.5))


def test_each_screenshot_gets_its_own_answer() -> None:
    matches = _rule().match(_embeddings((1.0, 0.0, 0.0, 0.0), (0.0, 0.0, 1.0, 0.0), (0.0, 0.0, 0.0, 1.0)))

    assert matches == [
        VisualBrandMatch(brand_id=EXAMPLE_BANK, similarity_ratio=1.0),
        VisualBrandMatch(brand_id=MAPLE_TRUST, similarity_ratio=1.0),
        None,
    ]


def test_a_similarity_rounded_just_past_one_is_kept_at_one() -> None:
    (closeness,) = _rule().compare(_embeddings((1.0000004, 0.0, 0.0, 0.0)))

    assert closeness.closest.similarity_ratio == 1.0


def test_an_ordinary_page_close_to_the_screenshot_stops_the_match() -> None:
    screenshot = _embeddings(_unit(1.0, 0.0, 0.0, 0.1))

    with_ordinary_twin = _rule(unbranded=(_unit(1.0, 0.0, 0.0, 0.2),)).match(screenshot)
    with_other_ordinary_page = _rule().match(screenshot)

    assert with_ordinary_twin == [None]
    assert with_other_ordinary_page[0] is not None


def test_without_unbranded_pages_there_is_no_closest_ordinary_page() -> None:
    (closeness,) = _rule(unbranded=()).compare(_embeddings((1.0, 0.0, 0.0, 0.0)))

    assert closeness.unbranded_similarity_ratio is None
    assert closeness.unbranded_source is None
    assert closeness.find_match() is not None


def test_embeddings_are_compared_with_one_named_reference_page() -> None:
    reference = BrandCloseness(brand_id=EXAMPLE_BANK, reference_source="urlscan:b", similarity_ratio=0.5)

    similarities = _rule().compare_with_reference(
        _embeddings((1.0, 0.0, 0.0, 0.0), (0.0, 0.0, 1.0, 0.0)), reference
    )

    np.testing.assert_allclose(similarities, [math.sqrt(0.5), 0.0], atol=1e-6)


def test_a_reference_page_that_is_not_installed_cannot_be_compared_with() -> None:
    reference = BrandCloseness(brand_id=MAPLE_TRUST, reference_source="urlscan:a", similarity_ratio=0.5)

    with pytest.raises(ConfigurationError, match="no installed reference page"):
        _rule().compare_with_reference(_embeddings((1.0, 0.0, 0.0, 0.0)), reference)
