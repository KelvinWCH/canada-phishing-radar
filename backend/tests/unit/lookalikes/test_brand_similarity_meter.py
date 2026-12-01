import pytest

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.brand_similarity_meter import (
    BrandSimilarity,
    BrandSimilarityMeter,
    BrandWordLocation,
)
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from tests.examples.fictional_brands import FICTIONAL_BRANDS


@pytest.fixture(scope="module")
def meter(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> BrandSimilarityMeter:
    return BrandSimilarityMeter(FICTIONAL_BRANDS, fictional_public_suffix_list, confusable_skeleton)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "examplebank-login.test",
            BrandSimilarity(
                brand_id=BrandId("example-bank"),
                brand_word="examplebank",
                similarity_ratio=1.0,
                location=BrandWordLocation.REGISTRABLE_LABEL,
            ),
        ),
        (
            "examp1ebank.test",
            BrandSimilarity(
                brand_id=BrandId("example-bank"),
                brand_word="examplebank",
                similarity_ratio=1.0,
                location=BrandWordLocation.REGISTRABLE_LABEL,
            ),
        ),
        (
            "mapletrust.evil.test",
            BrandSimilarity(
                brand_id=BrandId("maple-trust"),
                brand_word="mapletrust",
                similarity_ratio=1.0,
                location=BrandWordLocation.SUBDOMAIN,
            ),
        ),
        (
            "examplebank.examplebank.co.test",
            BrandSimilarity(
                brand_id=BrandId("example-bank"),
                brand_word="examplebank",
                similarity_ratio=1.0,
                location=BrandWordLocation.REGISTRABLE_LABEL,
            ),
        ),
        (
            "equalquarter.test",
            BrandSimilarity(
                brand_id=BrandId("equal-quarter"),
                brand_word="equalquarter",
                similarity_ratio=1.0,
                location=BrandWordLocation.REGISTRABLE_LABEL,
            ),
        ),
    ],
)
def test_measure_finds_the_closest_brand_word_and_where_it_is(
    text: str, expected: BrandSimilarity, meter: BrandSimilarityMeter
) -> None:
    assert meter.measure(DomainName.parse(text)) == expected


def test_measure_scores_near_misses_by_edit_distance(meter: BrandSimilarityMeter) -> None:
    similarity = meter.measure(DomainName("exampelbank.test"))

    assert similarity is not None
    assert similarity.brand_word == "examplebank"
    assert similarity.similarity_ratio == pytest.approx(1 - 1 / 11)


def test_measure_compares_hyphen_tokens_on_their_own(meter: BrandSimilarityMeter) -> None:
    similarity = meter.measure(DomainName("secure-mapletrst-portal.test"))

    assert similarity is not None
    assert similarity.brand_word == "mapletrust"
    assert similarity.similarity_ratio == pytest.approx(1 - 1 / 10)


def test_measure_is_lexical_so_official_names_score_too(meter: BrandSimilarityMeter) -> None:
    similarity = meter.measure(DomainName("examplebank.test"))

    assert similarity is not None
    assert similarity.similarity_ratio == 1.0


def test_measure_leaves_short_tokens_to_the_lookalike_rules(meter: BrandSimilarityMeter) -> None:
    similarity = meter.measure(DomainName("exb-login.test"))

    assert similarity is not None
    assert similarity.similarity_ratio < 0.5


def test_measure_gives_none_for_a_public_suffix(meter: BrandSimilarityMeter) -> None:
    assert meter.measure(DomainName("freehost.test")) is None


def test_meter_needs_at_least_one_brand(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    with pytest.raises(ConfigurationError):
        BrandSimilarityMeter([], fictional_public_suffix_list, confusable_skeleton)
