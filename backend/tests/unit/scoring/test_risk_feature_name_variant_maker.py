import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.models.name_variant import NameEditKind
from phishing_radar.scoring.risk_feature_name_variant_maker import RiskFeatureNameVariantMaker
from phishing_radar.scoring.risk_features import RiskFeatures


@pytest.fixture
def maker(
    fictional_risk_features: RiskFeatures, fictional_public_suffix_list: PublicSuffixList
) -> RiskFeatureNameVariantMaker:
    return RiskFeatureNameVariantMaker(fictional_risk_features, fictional_public_suffix_list)


def _variants(maker: RiskFeatureNameVariantMaker, text: str) -> dict[NameEditKind, str]:
    return {
        variant.edit_kind: variant.domain_name.unicode_form
        for variant in maker.make_variants(DomainName.parse(text))
    }


def test_each_edit_changes_the_name_its_own_way(maker: RiskFeatureNameVariantMaker) -> None:
    assert _variants(maker, "login.examplebank-secure2.test") == {
        NameEditKind.REGISTRABLE_DOMAIN_NAME: "examplebank-secure2.test",
        NameEditKind.WITHOUT_PHISHING_WORDS: "examplebank2.test",
        NameEditKind.WITHOUT_DIGITS_AND_HYPHENS: "login.examplebanksecure.test",
        NameEditKind.DOT_COM: "login.examplebank-secure2.com",
        NameEditKind.WITHOUT_BRAND_WORD: "login.secure2.test",
    }


def test_variants_come_in_edit_kind_order(maker: RiskFeatureNameVariantMaker) -> None:
    kinds = [
        variant.edit_kind for variant in maker.make_variants(DomainName.parse("login.examplebank-2.test"))
    ]

    assert kinds == sorted(kinds, key=list(NameEditKind).index)


def test_edits_that_change_nothing_or_leave_no_name_are_left_out(maker: RiskFeatureNameVariantMaker) -> None:
    assert _variants(maker, "examplebank.test") == {NameEditKind.DOT_COM: "examplebank.com"}


def test_a_name_already_ending_in_com_gets_no_dot_com_edit(maker: RiskFeatureNameVariantMaker) -> None:
    assert NameEditKind.DOT_COM not in _variants(maker, "examplebank-login.com")


def test_dot_com_replaces_a_free_hosts_whole_suffix(maker: RiskFeatureNameVariantMaker) -> None:
    assert (
        _variants(maker, "examplebank-login.freehost.test")[NameEditKind.DOT_COM] == "examplebank-login.com"
    )


def test_a_punycode_name_is_edited_in_its_readable_form(maker: RiskFeatureNameVariantMaker) -> None:
    variants = _variants(maker, "ex\N{CYRILLIC SMALL LETTER A}mplebank-login.test")

    assert variants[NameEditKind.WITHOUT_PHISHING_WORDS] == "ex\N{CYRILLIC SMALL LETTER A}mplebank.test"
    assert variants[NameEditKind.WITHOUT_BRAND_WORD] == "login.test"
