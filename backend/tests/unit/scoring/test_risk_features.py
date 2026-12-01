import math
import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.top_level_domain_codes import OTHER_CODE, TopLevelDomainCodes
from phishing_radar.scoring.models.risk_score import MAX_LABEL_LENGTH, ScoreReason
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures, RiskFeatureValues

CYRILLIC_SMALL_A = "\N{CYRILLIC SMALL LETTER A}"
_LABEL = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,14}[a-z0-9])?", fullmatch=True)


def _compute(risk_features: RiskFeatures, text: str) -> RiskFeatureValues:
    return risk_features.compute(DomainName.parse(text))


def test_brand_word_with_a_phishing_word_is_described_with_the_word(
    fictional_risk_features: RiskFeatures,
) -> None:
    values = _compute(fictional_risk_features, "examplebank-login.test")

    assert values.brand_word == "examplebank"
    assert values.brand_similarity_ratio == 1.0
    assert values.phishing_words == ("login",)
    assert values.has_brand_with_phishing_word
    assert not values.is_brand_in_subdomain
    assert not values.is_brand_word_disguised
    assert values.describe(RiskFeature.BRAND_WITH_PHISHING_WORD) == "Brand word + 'login'"
    assert values.describe(RiskFeature.BRAND_SIMILARITY) == "Contains 'examplebank'"


def test_a_leading_www_label_is_ignored(fictional_risk_features: RiskFeatures) -> None:
    assert _compute(fictional_risk_features, "www.examplebank-login.test") == _compute(
        fictional_risk_features, "examplebank-login.test"
    )


def test_www_as_the_registrable_label_is_kept(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, "www.test")

    assert values.label_count == 2
    assert values.main_label_length == 3


def test_phishing_words_inside_the_brand_word_are_not_lures(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, "examplebank.test")

    assert values.brand_word == "examplebank"
    assert values.phishing_words == ()
    assert not values.has_brand_with_phishing_word
    assert values.describe(RiskFeature.PHISHING_WORD_COUNT) == "No phishing words"


def test_a_near_miss_of_the_brand_word_keeps_its_own_words_out_of_the_lures(
    fictional_risk_features: RiskFeatures,
) -> None:
    values = _compute(fictional_risk_features, "exampelbank.test")

    assert values.brand_word == "examplebank"
    assert 0.75 <= values.brand_similarity_ratio < 1.0
    assert values.phishing_words == ()
    assert values.describe(RiskFeature.BRAND_SIMILARITY).startswith("Close to 'examplebank' (")


def test_brand_word_split_by_hyphens_still_hides_its_own_words(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, "example-bank-verify.test")

    assert values.brand_word == "examplebank"
    assert values.phishing_words == ("verify",)


def test_brand_word_in_a_subdomain(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, "examplebank.secure-login.test")

    assert values.is_brand_in_subdomain
    assert values.phishing_words == ("secure", "login")
    assert values.label_count == 3
    assert values.describe(RiskFeature.BRAND_IN_SUBDOMAIN) == "Brand word in a subdomain"
    assert values.describe(RiskFeature.PHISHING_WORD_COUNT) == "2 phishing words, like 'secure'"


def test_a_cyrillic_letter_disguises_the_brand_word(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, f"ex{CYRILLIC_SMALL_A}mplebank.test")

    assert values.is_punycode
    assert values.has_mixed_scripts
    assert values.lookalike_letter_count == 1
    assert values.is_brand_word_disguised
    assert values.describe(RiskFeature.DISGUISED_BRAND_WORD) == "Brand word hidden by look-alikes"


def test_a_lure_in_another_label_counts_even_when_the_brand_word_holds_it(
    fictional_risk_features: RiskFeatures,
) -> None:
    values = _compute(fictional_risk_features, "examplebank.bank-login.test")

    assert values.phishing_words == ("bank", "login")


def test_zero_and_one_between_letters_count_as_substitutions(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, "examp1eb4nk-c0ok.test")

    assert values.character_substitution_count == 2
    assert not values.is_punycode
    assert not values.has_mixed_scripts


def test_free_hosting_suffix_comes_from_the_private_section(fictional_risk_features: RiskFeatures) -> None:
    assert _compute(fictional_risk_features, "examplebank.freehost.test").is_free_hosting
    assert not _compute(fictional_risk_features, "examplebank.co.test").is_free_hosting


def test_counts_cover_the_names_own_labels_only(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, "a1-b2-c3.co.test")

    assert values.name_length == len("a1-b2-c3.co.test")
    assert values.main_label_length == len("a1-b2-c3")
    assert values.label_count == 3
    assert values.digit_count == 3
    assert values.hyphen_count == 2
    assert values.name_entropy == pytest.approx(math.log2(6))
    assert values.vowel_ratio == pytest.approx(1 / 3)
    assert values.longest_consonant_run == 1
    assert values.top_level_domain == "test"


def test_one_repeated_letter_has_no_entropy(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, "aaaa.test")

    assert values.name_entropy == 0.0
    assert values.vowel_ratio == 1.0
    assert values.longest_consonant_run == 0
    assert values.brand_word is None
    assert values.describe(RiskFeature.BRAND_WITH_PHISHING_WORD) == "No brand word + phishing word"


def test_a_name_that_is_a_public_suffix_still_gets_features(fictional_risk_features: RiskFeatures) -> None:
    values = _compute(fictional_risk_features, "freehost.test")

    assert values.main_label_length == 0
    assert values.is_free_hosting
    assert values.brand_similarity_ratio == 0.0


def test_row_follows_the_feature_order_and_codes_the_top_level_domain(
    fictional_risk_features: RiskFeatures,
) -> None:
    values = _compute(fictional_risk_features, "examplebank-login.test")
    tld_column = list(RiskFeature).index(RiskFeature.TOP_LEVEL_DOMAIN)

    known = values.to_row(TopLevelDomainCodes(["example", "test"]))
    unknown = values.to_row(TopLevelDomainCodes(["example"]))

    assert len(known) == len(RiskFeature)
    assert known[tld_column] == 2.0
    assert unknown[tld_column] == float(OTHER_CODE)
    assert known[list(RiskFeature).index(RiskFeature.NAME_LENGTH)] == float(len("examplebank-login.test"))
    assert known[list(RiskFeature).index(RiskFeature.BRAND_WITH_PHISHING_WORD)] == 1.0


def test_feature_keys_are_valid_score_reason_keys_and_every_feature_has_a_label() -> None:
    for feature in RiskFeature:
        reason = ScoreReason(feature=feature.value, label=feature.label, contribution=0.1)

        assert reason.feature == feature.value
        assert re.fullmatch(r"[a-z][a-z0-9_]*", feature.value)
    assert len({feature.label for feature in RiskFeature}) == len(RiskFeature)


def test_long_descriptions_are_cut_to_the_reason_label_limit(fictional_risk_features: RiskFeatures) -> None:
    long_top_level_domain = "a" * 63
    values = _compute(fictional_risk_features, f"shop.{long_top_level_domain}")

    description = values.describe(RiskFeature.TOP_LEVEL_DOMAIN)

    assert len(description) == MAX_LABEL_LENGTH
    assert description.endswith("...")


@given(labels=st.lists(_LABEL, min_size=1, max_size=4))
def test_every_name_gets_finite_values_and_short_descriptions(
    fictional_risk_features: RiskFeatures, labels: list[str]
) -> None:
    try:
        domain_name = DomainName(".".join([*labels, "test"]))
    except InvalidValueError:
        return
    values = fictional_risk_features.compute(domain_name)

    row = values.to_row(TopLevelDomainCodes(["test"]))

    assert all(math.isfinite(value) for value in row)
    for feature in RiskFeature:
        assert 1 <= len(values.describe(feature)) <= MAX_LABEL_LENGTH
