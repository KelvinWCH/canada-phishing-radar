import functools
from typing import Final

import pytest
from hypothesis import assume, given, reject
from hypothesis import strategies as st
from rapidfuzz.distance import DamerauLevenshtein

from phishing_radar.brands.models.brand import Brand
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.lookalikes.brand_lookalike_detector import BrandLookalikeDetector
from phishing_radar.lookalikes.brand_words import EVERYDAY_WORDS, compute_typo_tolerance, is_plausible_typo
from phishing_radar.lookalikes.comparable_name import ComparableLabel, ComparableNameReader
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton, fold_ascii_lookalikes
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.lookalikes.phishing_words import PHISHING_WORDS, SHORT_WORD_MAX_LENGTH, has_phishing_word
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from tests.examples.fictional_brands import FICTIONAL_BRANDS, build_brand

type ExpectedMatch = tuple[str, MatchKind, str] | None

HOMOGLYPH: Final = MatchKind.HOMOGLYPH
TLD_SWAP: Final = MatchKind.TLD_SWAP
TYPO: Final = MatchKind.TYPO
INSERTION: Final = MatchKind.INSERTION
COMBO: Final = MatchKind.COMBO
IN_SUBDOMAIN: Final = MatchKind.BRAND_IN_SUBDOMAIN

_DIGIT_REMOVAL: Final = str.maketrans("", "", "0123456789")

CYRILLIC_A: Final = "\u0430"
CYRILLIC_IE: Final = "\u0435"
A_WITH_DIAERESIS: Final = "\u00e4"

POSITIVE_CASES: Final[list[tuple[str, ExpectedMatch]]] = [
    ("examplebank-uas6-cams.test", ("example-bank", MatchKind.COMBO, "examplebank")),
    ("cams-mapletrust.test", ("maple-trust", MatchKind.COMBO, "mapletrust")),
    ("examplebank-login.test", ("example-bank", COMBO, "examplebank")),
    ("secure-examplebank.test", ("example-bank", COMBO, "examplebank")),
    ("examplebanklogin.test", ("example-bank", COMBO, "examplebank")),
    ("examplebank-l0gin.test", ("example-bank", COMBO, "examplebank")),
    ("myexamplebank.test", ("example-bank", COMBO, "examplebank")),
    ("examplebank-ca.test", ("example-bank", COMBO, "examplebank")),
    ("connexion-examplebank.test", ("example-bank", COMBO, "examplebank")),
    ("exampleonline-verify.test", ("example-bank", COMBO, "exampleonline")),
    ("examplebank-verify.freehost.test", ("example-bank", COMBO, "examplebank")),
    ("exb-examplebank.test", ("example-bank", COMBO, "examplebank")),
    ("exb-login.test", ("example-bank", COMBO, "exb")),
    ("exb-securelogin.test", ("example-bank", COMBO, "exb")),
    ("login-exb.test", ("example-bank", COMBO, "exb")),
    ("maple-login.test", ("maple-trust", COMBO, "maple")),
    ("mapletrust-online.test", ("maple-trust", COMBO, "mapletrust")),
    ("td-login.test", ("teal-dominion", COMBO, "td")),
    ("eq-login.test", ("equal-quarter", COMBO, "eq")),
    ("equalquarterbank-secure.test", ("equal-quarter", COMBO, "equalquarterbank")),
    ("neo-login.test", ("neo-example", COMBO, "neo")),
    ("neoexample-wallet.test", ("neo-example", COMBO, "neoexample")),
    ("transac-login.test", ("transac", COMBO, "transac")),
    ("transacpay-refund.test", ("transac", COMBO, "transacpay")),
    ("acme-login.test", ("acme-financial", COMBO, "acme")),
    ("acfinancial-login.test", ("ac-financial", COMBO, "acfinancial")),
    ("examplebank.co.test", ("example-bank", TLD_SWAP, "examplebank.co.test")),
    ("examplebank.example", ("example-bank", TLD_SWAP, "examplebank.example")),
    ("examplebank.freehost.test", ("example-bank", TLD_SWAP, "examplebank.freehost.test")),
    ("examplebank.pages.example", ("example-bank", TLD_SWAP, "examplebank.pages.example")),
    ("login.examplebank.co.test", ("example-bank", TLD_SWAP, "examplebank.co.test")),
    ("examplebank.any.wild.test", ("example-bank", TLD_SWAP, "examplebank.any.wild.test")),
    ("exampleonline.co.test", ("example-bank", TLD_SWAP, "exampleonline.co.test")),
    ("secure.exb.co.test", ("example-bank", TLD_SWAP, "exb.co.test")),
    ("login.td.co.test", ("teal-dominion", TLD_SWAP, "td.co.test")),
    ("tealdominion.freehost.test", ("teal-dominion", TLD_SWAP, "tealdominion.freehost.test")),
    ("equalquarter.co.test", ("equal-quarter", TLD_SWAP, "equalquarter.co.test")),
    ("login.transac.co.test", ("transac", TLD_SWAP, "transac.co.test")),
    ("examplebank.secure-login.test", ("example-bank", IN_SUBDOMAIN, "examplebank")),
    ("examplebank.test.evil.test", ("example-bank", IN_SUBDOMAIN, "examplebank.test")),
    ("www.examplebank.test.account-check.test", ("example-bank", IN_SUBDOMAIN, "examplebank.test")),
    ("exb.secure-login.test", ("example-bank", IN_SUBDOMAIN, "exb")),
    ("exb.login2.test", ("example-bank", IN_SUBDOMAIN, "exb")),
    ("login.exb.cdn.test", ("example-bank", IN_SUBDOMAIN, "exb")),
    ("exb-app.cdn.test", ("example-bank", IN_SUBDOMAIN, "exb")),
    ("td.test.cdn.test", ("teal-dominion", IN_SUBDOMAIN, "td")),
    ("examplebank.www.wild.test", ("example-bank", IN_SUBDOMAIN, "examplebank")),
    ("mapletrust.cdn.example", ("maple-trust", IN_SUBDOMAIN, "mapletrust")),
    ("example-bank1.test", ("example-bank", INSERTION, "example-bank1")),
    ("e-x-a-m-p-l-e-b-a-n-k.test", ("example-bank", INSERTION, "e-x-a-m-p-l-e-b-a-n-k")),
    ("examplebank2024.test", ("example-bank", INSERTION, "examplebank2024")),
    ("maple-trust.test", ("maple-trust", INSERTION, "maple-trust")),
    ("teal-dominion.co.test", ("teal-dominion", INSERTION, "teal-dominion")),
    ("exampelbank.test", ("example-bank", TYPO, "exampelbank")),
    ("examplbank.test", ("example-bank", TYPO, "examplbank")),
    ("exampplebank.test", ("example-bank", TYPO, "exampplebank")),
    ("examplebanks.test", ("example-bank", TYPO, "examplebanks")),
    ("exampelbank-login.test", ("example-bank", TYPO, "exampelbank")),
    ("tealdomnion.test", ("teal-dominion", TYPO, "tealdomnion")),
    ("mapeltrust.test", ("maple-trust", TYPO, "mapeltrust")),
    ("acmefinancail.test", ("acme-financial", TYPO, "acmefinancail")),
    ("acfinancail.test", ("ac-financial", TYPO, "acfinancail")),
    ("equalquarterbnak.test", ("equal-quarter", TYPO, "equalquarterbnak")),
    ("neoexampel.test", ("neo-example", TYPO, "neoexampel")),
    ("examplbanklogin.test", ("example-bank", TYPO, "examplbank")),
    ("exampelbanklogin.test", ("example-bank", TYPO, "exampelbank")),
    ("loginexamplbank.test", ("example-bank", TYPO, "examplbank")),
    ("secureexamplebnak.test", ("example-bank", TYPO, "examplebnak")),
    ("my-securemapeltrust2-login.test", ("maple-trust", TYPO, "mapeltrust2")),
    ("cdn-tealdomnionverify.test", ("teal-dominion", TYPO, "tealdomnion")),
    ("examplbank.secure-login.test", ("example-bank", IN_SUBDOMAIN, "examplbank")),
    ("examplebnak.login.verify-acct.test", ("example-bank", IN_SUBDOMAIN, "examplebnak")),
    ("verifymapeltrust.cdn.test", ("maple-trust", IN_SUBDOMAIN, "mapeltrust")),
    ("examp1ebank.test", ("example-bank", HOMOGLYPH, "examp1ebank")),
    ("exarnplebank.test", ("example-bank", HOMOGLYPH, "exarnplebank")),
    ("tealdorninion.test", ("teal-dominion", HOMOGLYPH, "tealdorninion")),
    (f"ex{CYRILLIC_A}mplebank.test", ("example-bank", HOMOGLYPH, f"ex{CYRILLIC_A}mplebank")),
    ("xn--exmplebank-0qi.test", ("example-bank", HOMOGLYPH, f"ex{CYRILLIC_A}mplebank")),
    (f"ex{A_WITH_DIAERESIS}mplebank.test", ("example-bank", HOMOGLYPH, f"ex{A_WITH_DIAERESIS}mplebank")),
    (f"ex{CYRILLIC_A}mplebank.secure.test", ("example-bank", HOMOGLYPH, f"ex{CYRILLIC_A}mplebank")),
    ("examp1ebank-login.test", ("example-bank", HOMOGLYPH, "examp1ebank")),
    (f"{CYRILLIC_IE}xb-login.test", ("example-bank", HOMOGLYPH, f"{CYRILLIC_IE}xb")),
    ("examplebank.mapletrust.co.test", ("maple-trust", TLD_SWAP, "mapletrust.co.test")),
    ("exb-maple-login.test", ("maple-trust", COMBO, "maple")),
    ("exb-neo-login.test", ("example-bank", COMBO, "exb")),
]

NEGATIVE_CASES: Final[list[tuple[str, ExpectedMatch]]] = [
    ("examplebank.test", None),
    ("online.examplebank.test", None),
    ("exb.test", None),
    ("secure-login.exb.test", None),
    ("examplebank.co.test.examplebank.test", None),
    ("freehost.test", None),
    ("any.wild.test", None),
    ("secure-login.example.td", None),
    ("examplebankfoo.test", None),
    ("mapletrustees-club.test", None),
    ("bank-login.test", None),
    ("example.test", None),
    ("exb.co.test", None),
    ("transac.co.test", None),
    ("maple.test", None),
    ("maple-syrup.test", None),
    ("maples-login.test", None),
    ("ltd-login.test", None),
    ("equity-login.test", None),
    ("neon-login.test", None),
    ("transactions-login.test", None),
    ("acmes-login.test", None),
    ("rnaple-login.test", None),
    ("exb.cgiallpayments.test", None),
    ("exb-12b.fissionlabs-aiportal.test", None),
    ("aitrading-td.cdn.test", None),
    ("app.feature-td-12.internal.cdn.test", None),
    ("exb-demo-12.web-dev.shop.test", None),
    ("exb.web01.example.test", None),
    ("exb-demo.app2.example.test", None),
    ("samplebank.test", None),
    ("bcfinancial.test", None),
    ("loginsamplebank.test", None),
    ("securebcfinancial-online.test", None),
    ("samplebank.login.test", None),
    ("nationalpark-bank-login.test", None),
]


def _describe(match: LookalikeMatch | None) -> ExpectedMatch:
    if match is None:
        return None
    return match.brand_id, match.match_kind, match.matched_text


def test_case_table_is_large_enough() -> None:
    assert len(POSITIVE_CASES) + len(NEGATIVE_CASES) >= 60
    assert {expected[1] for _, expected in POSITIVE_CASES if expected is not None} == {
        HOMOGLYPH,
        TLD_SWAP,
        TYPO,
        INSERTION,
        COMBO,
        IN_SUBDOMAIN,
    }


@pytest.mark.parametrize(("text", "expected"), POSITIVE_CASES + NEGATIVE_CASES)
def test_detect_gives_the_expected_match(
    text: str, expected: ExpectedMatch, fictional_detector: BrandLookalikeDetector
) -> None:
    match = fictional_detector.detect(DomainName.parse(text))

    assert _describe(match) == expected


@pytest.mark.parametrize(
    ("text", "similarity_ratio"),
    [
        ("examplebank-login.test", 1.0),
        ("examplebank.co.test", 1.0),
        (f"ex{CYRILLIC_A}mplebank.test", 1.0),
        ("exampelbank.test", 1 - 1 / 11),
        ("examplebanks.test", 1 - 1 / 12),
        ("example-bank1.test", 1 - 2 / 13),
    ],
)
def test_similarity_ratio_is_one_for_exact_copies_and_lower_for_edits(
    text: str, similarity_ratio: float, fictional_detector: BrandLookalikeDetector
) -> None:
    match = fictional_detector.detect(DomainName.parse(text))

    assert match is not None
    assert match.similarity_ratio == pytest.approx(similarity_ratio)


def test_detect_keeps_the_name_it_was_given(fictional_detector: BrandLookalikeDetector) -> None:
    domain_name = DomainName.parse("examplebank-login.test")

    match = fictional_detector.detect(domain_name)

    assert match is not None
    assert match.domain_name == domain_name


def test_wildcard_certificate_names_are_detected_without_the_wildcard(
    fictional_detector: BrandLookalikeDetector,
) -> None:
    domain_names = Certificate.parse_domain_names(
        ["*.examplebank-login.test", "*.exb.test", "*.freehost.test"]
    )

    matches = {
        domain_name.value: _describe(fictional_detector.detect(domain_name)) for domain_name in domain_names
    }

    assert matches == {
        "examplebank-login.test": ("example-bank", COMBO, "examplebank"),
        "exb.test": None,
        "freehost.test": None,
    }


def test_popular_registrable_names_are_never_matched(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    detector = BrandLookalikeDetector(
        FICTIONAL_BRANDS,
        fictional_public_suffix_list,
        confusable_skeleton,
        popular_domain_names=frozenset({DomainName("examplebank-login.test")}),
    )

    assert detector.detect(DomainName("examplebank-login.test")) is None
    assert detector.detect(DomainName("www.examplebank-login.test")) is None
    assert detector.detect(DomainName("examplebank-login.co.test")) is not None
    assert detector.detect_feed_target(DomainName("examplebank-login.test"), "Example Bank") is None


def test_subdomains_of_a_popular_free_hosting_platform_are_still_checked(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    platform = DomainName("sitebuilder.test")
    detector = BrandLookalikeDetector(
        FICTIONAL_BRANDS,
        fictional_public_suffix_list,
        confusable_skeleton,
        popular_domain_names=frozenset({platform, DomainName("popular.test")}),
        free_hosting_domain_names=frozenset({platform}),
    )

    assert _describe(detector.detect(DomainName("examplebank-login.sitebuilder.test"))) == (
        "example-bank",
        IN_SUBDOMAIN,
        "examplebank",
    )
    assert detector.detect_feed_target(DomainName("x7.sitebuilder.test"), "Example Bank") is not None
    assert detector.detect(DomainName("examplebank-login.popular.test")) is None
    assert detector.detect_feed_target(DomainName("sitebuilder.test"), "Example Bank") is None


def test_certificate_names_need_support_for_a_typo_of_a_short_brand_word(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    nova_pay = build_brand("Nova Pay", official=("novapay.test",), keywords=("novapay",))
    detector = BrandLookalikeDetector(
        [*FICTIONAL_BRANDS, nova_pay], fictional_public_suffix_list, confusable_skeleton
    )

    assert _describe(detector.detect(DomainName("novapey.test"))) == ("nova-pay", TYPO, "novapey")
    assert detector.detect_certificate_name(DomainName("novapey.test")) is None
    assert detector.detect_certificate_name(DomainName("novapey-fire.test")) is None
    assert _describe(detector.detect_certificate_name(DomainName("novapey-login.test"))) == (
        "nova-pay",
        TYPO,
        "novapey",
    )
    assert _describe(detector.detect_certificate_name(DomainName("secure.novapey.test"))) == (
        "nova-pay",
        TYPO,
        "novapey",
    )
    assert _describe(detector.detect_certificate_name(DomainName("examplebamk.test"))) == (
        "example-bank",
        TYPO,
        "examplebamk",
    )


def test_certificate_names_need_support_for_a_misspelt_short_brand_word_in_a_subdomain_or_glued_on(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    nova_pay = build_brand("Nova Pay", official=("novapay.test",), keywords=("novapay",))
    detector = BrandLookalikeDetector(
        [*FICTIONAL_BRANDS, nova_pay], fictional_public_suffix_list, confusable_skeleton
    )

    assert _describe(detector.detect(DomainName("novapey.cdn.test"))) == ("nova-pay", IN_SUBDOMAIN, "novapey")
    assert detector.detect_certificate_name(DomainName("novapey.cdn.test")) is None
    assert _describe(detector.detect_certificate_name(DomainName("novapey.login.test"))) == (
        "nova-pay",
        IN_SUBDOMAIN,
        "novapey",
    )
    assert _describe(detector.detect_certificate_name(DomainName("novapeylogin.test"))) == (
        "nova-pay",
        TYPO,
        "novapey",
    )
    assert detector.detect_certificate_name(DomainName("novapeyfire.test")) is None


def test_a_keyword_of_a_short_prefix_and_a_generic_word_needs_a_word_start(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    zed_transfer = build_brand("Zed Transfer", official=("zedtransfer.test",), keywords=("ztransfer",))
    detector = BrandLookalikeDetector(
        [*FICTIONAL_BRANDS, zed_transfer], fictional_public_suffix_list, confusable_skeleton
    )

    assert detector.detect(DomainName("quiztransfer.login.test")) is None
    assert detector.detect(DomainName("quiztransfer-login.test")) is None
    assert _describe(detector.detect(DomainName("ztransfer.login.test"))) == (
        "zed-transfer",
        IN_SUBDOMAIN,
        "ztransfer",
    )
    assert _describe(detector.detect(DomainName("quiz-ztransfer.login.test"))) == (
        "zed-transfer",
        IN_SUBDOMAIN,
        "ztransfer",
    )
    assert _describe(detector.detect(DomainName("quiztransfer-z-transfer.login.test"))) == (
        "zed-transfer",
        IN_SUBDOMAIN,
        "z-transfer",
    )
    assert _describe(detector.detect(DomainName("ztransfer-login.test"))) == (
        "zed-transfer",
        COMBO,
        "ztransfer",
    )


@pytest.fixture
def harbour_national_detector(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> BrandLookalikeDetector:
    harbour_national = build_brand(
        "Harbour National", official=("harbournational.test",), keywords=("nationalbank", "harbournational")
    )
    return BrandLookalikeDetector(
        [*FICTIONAL_BRANDS, harbour_national], fictional_public_suffix_list, confusable_skeleton
    )


@pytest.mark.parametrize(
    "text",
    [
        "riverbendnationalbank-login.test",
        "help.riverbendnationalbank.test",
        "kestrel-national-bank-login.test",
        "login.kestrel-national-bank.test",
        "nationalbanknote-museum.test",
        "nationalbank-eastport-login.test",
        "nationalbank.co.test",
        "nationalpark-login.test",
    ],
)
def test_a_generic_phrase_keyword_inside_another_name_never_matches(
    text: str, harbour_national_detector: BrandLookalikeDetector
) -> None:
    assert harbour_national_detector.detect(DomainName(text)) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("nationalbank-login.test", ("harbour-national", COMBO, "nationalbank")),
        ("mynationalbank.test", ("harbour-national", COMBO, "nationalbank")),
        ("secure-national-bank-of-canada.test", ("harbour-national", COMBO, "national-bank")),
        ("nationalbankofcanada-verify.test", ("harbour-national", COMBO, "nationalbank")),
        ("nationalbank-verify.qx7host.test", ("harbour-national", IN_SUBDOMAIN, "nationalbank")),
        ("login.nationalbank.co.test", ("harbour-national", TLD_SWAP, "nationalbank.co.test")),
        ("natinalbank-login.test", ("harbour-national", TYPO, "natinalbank")),
    ],
)
def test_a_generic_phrase_keyword_standing_on_its_own_still_matches(
    text: str, expected: ExpectedMatch, harbour_national_detector: BrandLookalikeDetector
) -> None:
    assert _describe(harbour_national_detector.detect(DomainName(text))) == expected


def test_detector_needs_at_least_one_brand(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    with pytest.raises(ConfigurationError):
        BrandLookalikeDetector([], fictional_public_suffix_list, confusable_skeleton)


@pytest.mark.parametrize(
    ("target_text", "expected"),
    [
        ("Example Bank", ("example-bank", MatchKind.FEED_TARGET, "Example Bank")),
        ("  EXAMPLE-BANK  ", ("example-bank", MatchKind.FEED_TARGET, "EXAMPLE-BANK")),
        ("Maple Trust Online Banking", ("maple-trust", MatchKind.FEED_TARGET, "Maple Trust Online Banking")),
        ("examplebank", ("example-bank", MatchKind.FEED_TARGET, "examplebank")),
        ("EXB", ("example-bank", MatchKind.FEED_TARGET, "EXB")),
        ("Example Bank / Maple Trust", ("example-bank", MatchKind.FEED_TARGET, "Example Bank / Maple Trust")),
        ("Example Bank of Canada", ("example-bank", MatchKind.FEED_TARGET, "Example Bank of Canada")),
        ("Ltd", None),
        ("Other", None),
        ("Transaction Brokers", None),
        ("Northern Example Bank", None),
        ("Maple Trustees Association", None),
        ("", None),
        ("   ", None),
    ],
)
def test_detect_feed_target_names_the_brand_a_feed_says_is_targeted(
    target_text: str, expected: ExpectedMatch, fictional_detector: BrandLookalikeDetector
) -> None:
    match = fictional_detector.detect_feed_target(DomainName("unrelated-name.test"), target_text)

    assert _describe(match) == expected
    if match is not None:
        assert match.similarity_ratio == 1.0


@pytest.mark.parametrize("text", ["login.examplebank.test", "freehost.test"])
def test_detect_feed_target_skips_official_names_and_public_suffixes(
    text: str, fictional_detector: BrandLookalikeDetector
) -> None:
    assert fictional_detector.detect_feed_target(DomainName(text), "Example Bank") is None


BRAND_WORD_POOL: Final = sorted(
    {word for brand in FICTIONAL_BRANDS for word in (*brand.keywords, *brand.short_tokens)}
)
PHISHING_WORD_POOL: Final = sorted(PHISHING_WORDS)
FILLER_TOKENS: Final = st.from_regex(r"[a-z0-9]{1,8}", fullmatch=True)
FICTIONAL_SUFFIXES: Final = st.sampled_from(["test", "co.test", "freehost.test", "example", "pages.example"])


def _labels(tokens: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    return st.lists(tokens, min_size=1, max_size=3).map("-".join)


def _domain_texts(tokens: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    return st.builds(
        lambda labels, suffix: ".".join([*labels, suffix]),
        st.lists(_labels(tokens), min_size=1, max_size=3),
        FICTIONAL_SUFFIXES,
    )


MIXED_TOKENS: Final = st.one_of(
    st.sampled_from(BRAND_WORD_POOL), st.sampled_from(PHISHING_WORD_POOL), FILLER_TOKENS
)


@given(
    brand=st.sampled_from(FICTIONAL_BRANDS),
    data=st.data(),
    prefix_labels=st.lists(_labels(MIXED_TOKENS), max_size=3),
)
def test_official_names_and_their_subdomains_never_match(
    brand: Brand, data: st.DataObject, prefix_labels: list[str], fictional_detector: BrandLookalikeDetector
) -> None:
    official = data.draw(st.sampled_from(sorted(brand.official_domain_names, key=str)))
    domain_name = DomainName(".".join([*prefix_labels, official.value]))

    assert fictional_detector.detect(domain_name) is None
    assert fictional_detector.detect_feed_target(domain_name, brand.display_name) is None


@given(text=_domain_texts(MIXED_TOKENS), data=st.data())
def test_detection_ignores_case_and_a_trailing_dot(
    text: str, data: st.DataObject, fictional_detector: BrandLookalikeDetector
) -> None:
    variant = "".join(character.upper() if data.draw(st.booleans()) else character for character in text)
    if data.draw(st.booleans()):
        variant += "."

    assert fictional_detector.detect(DomainName.parse(variant)) == fictional_detector.detect(
        DomainName.parse(text)
    )


@functools.cache
def _encodable_lookalikes(confusable_skeleton: ConfusableSkeleton, letter: str) -> tuple[str, ...]:
    lookalikes: list[str] = []
    prototype = confusable_skeleton.to_skeleton(letter)
    for character in sorted(confusable_skeleton.find_characters_like(prototype) - {letter}):
        try:
            domain_name = DomainName.parse(f"x{character}x.test")
        except InvalidValueError:
            continue
        parsed_character = domain_name.unicode_form.removeprefix("x").removesuffix("x.test")
        if confusable_skeleton.to_skeleton(parsed_character) != prototype:
            continue
        lookalikes.append(character)
    return tuple(lookalikes)


@given(brand=st.sampled_from(FICTIONAL_BRANDS), data=st.data())
def test_one_confusable_substitution_in_a_keyword_is_still_found(
    brand: Brand,
    data: st.DataObject,
    fictional_detector: BrandLookalikeDetector,
    confusable_skeleton: ConfusableSkeleton,
) -> None:
    keyword = data.draw(st.sampled_from(sorted(brand.keywords)))
    index = data.draw(st.integers(min_value=0, max_value=len(keyword) - 1))
    lookalikes = _encodable_lookalikes(confusable_skeleton, keyword[index])
    assume(lookalikes)
    character = data.draw(st.sampled_from(lookalikes))
    disguised = keyword[:index] + character + keyword[index + 1 :]
    try:
        domain_name = DomainName.parse(f"{disguised}.co.test")
    except InvalidValueError:
        reject()

    match = fictional_detector.detect(domain_name)

    assert match is not None
    assert match.brand_id == brand.id


def _is_near(text: str, word: str) -> bool:
    for length in range(max(1, len(word) - 2), len(word) + 3):
        for start in range(max(1, len(text) - length + 1)):
            if DamerauLevenshtein.distance(text[start : start + length], word, score_cutoff=2) <= 2:
                return True
    return False


def _label_forms(label: ComparableLabel) -> list[str]:
    forms = [label.joined, label.letters, label.lookalike_form, *label.tokens, *label.lookalike_tokens]
    return forms + [form.translate(_DIGIT_REMOVAL) for form in forms]


ALL_BRAND_WORDS: Final = sorted(
    {word for brand in FICTIONAL_BRANDS for word in brand.keywords}
    | {
        official.labels[0]
        for brand in FICTIONAL_BRANDS
        for official in brand.official_domain_names
        if len(official.labels[0]) >= 5
    }
)

SHORT_TOKENS: Final = frozenset(token for brand in FICTIONAL_BRANDS for token in brand.short_tokens)
UNRELATED_TOKENS: Final = st.one_of(st.sampled_from(PHISHING_WORD_POOL), FILLER_TOKENS)


@given(text=_domain_texts(UNRELATED_TOKENS))
def test_names_with_no_brand_word_nearby_and_no_short_token_never_match(
    text: str, fictional_detector: BrandLookalikeDetector, fictional_reader: ComparableNameReader
) -> None:
    domain_name = DomainName.parse(text)
    name = fictional_reader.read(domain_name)
    assume(name is not None)
    assert name is not None
    forms = [form for label in name.labels for form in _label_forms(label)]
    assume(not any(_is_near(form, word) for form in forms for word in ALL_BRAND_WORDS))
    assume(SHORT_TOKENS.isdisjoint(forms))

    assert fictional_detector.detect(domain_name) is None


SHORT_TOKEN_LABEL_PIECES: Final = st.tuples(
    st.lists(FILLER_TOKENS, max_size=2),
    st.sampled_from(sorted(SHORT_TOKENS)),
    st.lists(FILLER_TOKENS, max_size=2),
)


@given(pieces=SHORT_TOKEN_LABEL_PIECES, suffix=FICTIONAL_SUFFIXES)
def test_short_tokens_without_a_phishing_word_never_match(
    pieces: tuple[list[str], str, list[str]],
    suffix: str,
    fictional_detector: BrandLookalikeDetector,
    fictional_reader: ComparableNameReader,
) -> None:
    before, short_token, after = pieces
    fillers = [*before, *after]
    assume(SHORT_TOKENS.isdisjoint(fillers))
    for filler in fillers:
        assume(not has_phishing_word(filler))
        assume(not has_phishing_word(fictional_reader.read_label(filler).lookalike_form))
    label_text = "-".join([*before, short_token, *after])
    label = fictional_reader.read_label(label_text)
    assume(not any(_is_near(form, word) for form in _label_forms(label) for word in ALL_BRAND_WORDS))

    assert fictional_detector.detect(DomainName.parse(f"{label_text}.{suffix}")) is None


TYPO_KEYWORDS: Final = sorted(
    (keyword, brand.id)
    for brand in FICTIONAL_BRANDS
    for keyword in brand.keywords
    if compute_typo_tolerance(len(keyword)) > 0
)
LONG_LURE_WORDS: Final = sorted(word for word in PHISHING_WORDS if len(word) > SHORT_WORD_MAX_LENGTH)
NEVER_TYPOS: Final = frozenset(
    {*PHISHING_WORDS, *EVERYDAY_WORDS}
    | {word for brand in FICTIONAL_BRANDS for word in (*brand.keywords, *brand.short_tokens)}
)


def _slip(keyword: str, index: int, slip: str) -> str:
    if slip == "left_out":
        return keyword[:index] + keyword[index + 1 :]
    if slip == "swapped":
        return keyword[:index] + keyword[index + 1] + keyword[index] + keyword[index + 2 :]
    return keyword[:index] + keyword[index] + keyword[index:]


@given(data=st.data(), in_subdomain=st.booleans())
def test_a_one_letter_slip_in_a_keyword_glued_to_lure_words_is_found(
    data: st.DataObject, in_subdomain: bool, fictional_detector: BrandLookalikeDetector
) -> None:
    keyword, brand_id = data.draw(st.sampled_from(TYPO_KEYWORDS))
    index = data.draw(st.integers(min_value=1, max_value=len(keyword) - 2))
    typo = _slip(keyword, index, data.draw(st.sampled_from(["left_out", "swapped", "doubled"])))
    assume(typo != keyword and typo not in NEVER_TYPOS and is_plausible_typo(typo, keyword))
    before = data.draw(st.lists(st.sampled_from(LONG_LURE_WORDS), max_size=2))
    after = data.draw(st.lists(st.sampled_from(LONG_LURE_WORDS), max_size=2))
    label = "".join([*before, typo, *after])
    assume(len(label) <= 63 and fold_ascii_lookalikes(label) == label)
    other_brands_words = {
        word for brand in FICTIONAL_BRANDS if brand.id != brand_id for word in brand.keywords
    }
    assume(not any(_is_near(label, word) for word in other_brands_words))
    text = f"{label}.lure-free.test" if in_subdomain else f"{label}.test"

    match = fictional_detector.detect(DomainName(text))

    assert match is not None
    assert match.brand_id == brand_id
    assert match.match_kind is (IN_SUBDOMAIN if in_subdomain else TYPO)
