import pytest

from phishing_radar.brands.models.brand import Brand
from phishing_radar.lookalikes.brand_words import (
    BrandWords,
    compute_typo_tolerance,
    is_generic_phrase,
    is_plausible_typo,
)
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from tests.examples.fictional_brands import EQUAL_QUARTER, EXAMPLE_BANK, TRANSAC, build_brand


@pytest.mark.parametrize(("length", "tolerance"), [(3, 0), (5, 0), (6, 0), (7, 1), (11, 1), (12, 2), (16, 2)])
def test_typo_tolerance_grows_with_word_length(length: int, tolerance: int) -> None:
    assert compute_typo_tolerance(length) == tolerance


@pytest.mark.parametrize(
    ("candidate", "keyword", "expected"),
    [
        ("exampelbank", "examplebank", True),
        ("examplbank", "examplebank", True),
        ("examplebnak", "examplebank", True),
        ("samplebank", "examplebank", False),
        ("acfinancial", "acmefinancial", False),
        ("bcfinancial", "acfinancial", False),
        ("acmefinancail", "acmefinancial", True),
        ("mapeltrust", "mapletrust", True),
        ("onlineexampel", "onlineexample", True),
        ("onlinesample", "onlineexample", False),
        ("natinalbank", "nationalbank", True),
        ("nationalbnak", "nationalbank", True),
        ("nationalpark", "nationalbank", False),
        ("nationalbook", "nationalbank", False),
        ("onlinebnak", "onlinebank", True),
        ("onlinebanc", "onlinebank", False),
    ],
)
def test_plausible_typos_spare_the_generic_affix(candidate: str, keyword: str, expected: bool) -> None:
    assert is_plausible_typo(candidate, keyword) is expected


@pytest.mark.parametrize(
    ("keyword", "expected"),
    [
        ("nationalbank", True),
        ("banquenationale", True),
        ("onlinebank", True),
        ("examplebank", False),
        ("nationalbankofcanada", False),
        ("canadarevenue", False),
        ("bank", False),
    ],
)
def test_a_generic_phrase_is_only_generic_words_naming_no_country(keyword: str, expected: bool) -> None:
    assert is_generic_phrase(keyword) is expected


def test_name_words_are_the_display_names_words_and_the_words_that_link_them(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    brand = build_brand(
        "Harbour National Bank", official=("harbournational.test",), keywords=("nationalbank",)
    )

    brand_words = BrandWords.from_brand(
        brand,
        catalog_index=0,
        public_suffix_list=fictional_public_suffix_list,
        confusable_skeleton=confusable_skeleton,
    )

    assert brand_words.name_words == {"harbour", "national", "bank", "canada", "de", "du", "of"}


def test_from_brand_prepares_keywords_and_official_labels(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    brand_words = BrandWords.from_brand(
        EXAMPLE_BANK,
        catalog_index=0,
        public_suffix_list=fictional_public_suffix_list,
        confusable_skeleton=confusable_skeleton,
    )

    assert brand_words.keywords == ("exampleonline", "examplebank")
    assert brand_words.lookalike_keywords == ("exampleonline", "examplebank")
    assert brand_words.distinctive_official_labels == frozenset({"examplebank"})
    assert brand_words.short_token_official_labels == frozenset({"exb"})
    assert brand_words.official_domain_texts == ("examplebank.test", "exb.test")
    assert brand_words.every_word == frozenset({"exampleonline", "examplebank", "exb"})


@pytest.mark.parametrize(
    ("brand", "distinctive", "short_token_labels"),
    [(EQUAL_QUARTER, {"equalquarter"}, set()), (TRANSAC, set(), {"transac"})],
)
def test_official_labels_are_brand_words_only_when_distinctive_or_short_tokens(
    brand: Brand,
    distinctive: set[str],
    short_token_labels: set[str],
    fictional_public_suffix_list: PublicSuffixList,
    confusable_skeleton: ConfusableSkeleton,
) -> None:
    brand_words = BrandWords.from_brand(
        brand,
        catalog_index=0,
        public_suffix_list=fictional_public_suffix_list,
        confusable_skeleton=confusable_skeleton,
    )

    assert brand_words.distinctive_official_labels == distinctive
    assert brand_words.short_token_official_labels == short_token_labels


def test_everyday_and_short_official_labels_are_not_brand_words(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    brand = build_brand(
        "National Example",
        official=("canada.test", "nex.test"),
        keywords=("nationalexample",),
    )

    brand_words = BrandWords.from_brand(
        brand,
        catalog_index=0,
        public_suffix_list=fictional_public_suffix_list,
        confusable_skeleton=confusable_skeleton,
    )

    assert brand_words.distinctive_official_labels == frozenset()
    assert brand_words.short_token_official_labels == frozenset()
