from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.scoring.models.score_breakdown import NameSpan
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures

CYRILLIC_SMALL_A = "\N{CYRILLIC SMALL LETTER A}"
_LABEL = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,14}[a-z0-9])?", fullmatch=True)


def _spans(risk_features: RiskFeatures, text: str) -> tuple[NameSpan, ...]:
    domain_name = DomainName.parse(text)
    return risk_features.locate(domain_name, risk_features.compute(domain_name))


def _texts(risk_features: RiskFeatures, text: str, feature: RiskFeature) -> list[str]:
    readable = DomainName.parse(text).unicode_form
    return [
        readable[span.start : span.end] for span in _spans(risk_features, text) if span.feature == feature
    ]


def test_the_brand_word_and_the_phishing_word_are_placed_in_the_name(
    fictional_risk_features: RiskFeatures,
) -> None:
    name = "examplebank-login.test"

    assert _texts(fictional_risk_features, name, RiskFeature.BRAND_SIMILARITY) == ["examplebank"]
    assert _texts(fictional_risk_features, name, RiskFeature.PHISHING_WORD_COUNT) == ["login"]
    assert _texts(fictional_risk_features, name, RiskFeature.BRAND_WITH_PHISHING_WORD) == [
        "examplebank",
        "login",
    ]
    assert _texts(fictional_risk_features, name, RiskFeature.HYPHEN_COUNT) == ["-"]
    assert _texts(fictional_risk_features, name, RiskFeature.MAIN_LABEL_LENGTH) == ["examplebank-login"]
    assert _texts(fictional_risk_features, name, RiskFeature.TOP_LEVEL_DOMAIN) == ["test"]


def test_a_brand_word_in_a_subdomain_is_placed_there_and_the_leading_www_is_skipped(
    fictional_risk_features: RiskFeatures,
) -> None:
    name = "www.examplebank.secure-pages.test"

    assert _texts(fictional_risk_features, name, RiskFeature.BRAND_IN_SUBDOMAIN) == ["examplebank"]
    assert _texts(fictional_risk_features, name, RiskFeature.LABEL_COUNT) == ["examplebank"]
    assert _texts(fictional_risk_features, name, RiskFeature.PHISHING_WORD_COUNT) == ["secure"]


def test_positions_count_letters_of_the_readable_form_of_a_punycode_name(
    fictional_risk_features: RiskFeatures,
) -> None:
    name = f"ex{CYRILLIC_SMALL_A}mplebank-login.test"

    assert DomainName.parse(name).is_internationalized
    assert _texts(fictional_risk_features, name, RiskFeature.LOOKALIKE_LETTERS) == [CYRILLIC_SMALL_A]
    assert _texts(fictional_risk_features, name, RiskFeature.DISGUISED_BRAND_WORD) == [
        f"ex{CYRILLIC_SMALL_A}mplebank"
    ]
    assert _texts(fictional_risk_features, name, RiskFeature.PHISHING_WORD_COUNT) == ["login"]


def test_digits_posing_as_letters_and_a_free_hosting_suffix_are_placed(
    fictional_risk_features: RiskFeatures,
) -> None:
    name = "examp1ebank-2024.freehost.test"

    assert _texts(fictional_risk_features, name, RiskFeature.DIGIT_COUNT) == ["1", "2024"]
    assert _texts(fictional_risk_features, name, RiskFeature.CHARACTER_SUBSTITUTIONS) == ["1"]
    assert _texts(fictional_risk_features, name, RiskFeature.FREE_HOSTING_SUFFIX) == ["freehost.test"]
    assert _texts(fictional_risk_features, name, RiskFeature.BRAND_SIMILARITY) == ["examp1ebank"]


def test_a_brand_word_only_nearly_in_the_name_gets_no_span(fictional_risk_features: RiskFeatures) -> None:
    assert _texts(fictional_risk_features, "exampelbank.test", RiskFeature.BRAND_SIMILARITY) == []


def test_features_about_the_whole_name_get_no_span(fictional_risk_features: RiskFeatures) -> None:
    features = {span.feature for span in _spans(fictional_risk_features, "examplebank-login.test")}

    assert not features & {RiskFeature.NAME_LENGTH, RiskFeature.NAME_ENTROPY, RiskFeature.VOWEL_RATIO}


@given(labels=st.lists(_LABEL, min_size=1, max_size=3))
def test_every_span_names_a_feature_and_covers_what_it_says(
    fictional_risk_features: RiskFeatures, labels: list[str]
) -> None:
    domain_name = DomainName.parse(".".join([*labels, "test"]))
    readable = domain_name.unicode_form
    keys = {feature.value for feature in RiskFeature}

    for span in _spans(fictional_risk_features, ".".join([*labels, "test"])):
        covered = readable[span.start : span.end]
        assert span.feature in keys
        assert 0 <= span.start < span.end <= len(readable)
        if span.feature == RiskFeature.HYPHEN_COUNT:
            assert set(covered) == {"-"}
        if span.feature == RiskFeature.DIGIT_COUNT:
            assert covered.isdigit()
