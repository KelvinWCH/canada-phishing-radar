from dataclasses import replace
from datetime import UTC, date, datetime
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.assessments.models.assessment import Assessment, AssessmentOutcome, AssessmentReasonKind
from phishing_radar.assessments.rule_based_candidate_assessor import (
    REGISTRY_CATCH_ALL_PAGE_SHA256_BY_TLD,
    RuleBasedCandidateAssessor,
)
from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import Evidence, PageRecord, RegistrationRecord, VisualBrandMatch
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from tests.examples.fictional_brands import EXAMPLE_BANK, MAPLE_TRUST, TEAL_DOMINION

FIRST_SEEN_AT = datetime(2026, 12, 9, 7, 30, tzinfo=UTC)
CHECKED_AT = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)
FIRST_SEEN_ON = FIRST_SEEN_AT.date()
STREAM = frozenset({SightingSource.CERTIFICATE_STREAM})
OWN_ADDRESS: Final = "own address"
Kind = AssessmentReasonKind


@pytest.fixture(scope="module")
def assessor(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> RuleBasedCandidateAssessor:
    return RuleBasedCandidateAssessor(fictional_public_suffix_list, confusable_skeleton)


def _candidate(
    name: str,
    *,
    matched_text: str = "examplebank",
    match_kind: MatchKind = MatchKind.COMBO,
    brand: Brand = EXAMPLE_BANK,
    sources: frozenset[SightingSource] = STREAM,
) -> Candidate:
    domain_name = DomainName.parse(name)
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=brand.id,
            match_kind=match_kind,
            matched_text=matched_text,
            similarity_ratio=1.0,
        ),
        first_seen_at=FIRST_SEEN_AT,
        last_seen_at=FIRST_SEEN_AT,
        sources=sources,
        sighting_count=1,
    )


def _page(
    candidate: Candidate,
    *,
    title: str | None,
    final_url: str | None = OWN_ADDRESS,
    has_login_form: bool | None = False,
    form_actions: tuple[str, ...] = (),
) -> PageRecord:
    if final_url == OWN_ADDRESS:
        final_url = f"https://{candidate.domain_name.value}/"
    return PageRecord(
        candidate_id=candidate.candidate_id,
        captured_at=CHECKED_AT,
        title=title,
        final_url=None if final_url is None else Url.parse(final_url),
        has_login_form=has_login_form,
        form_action_domain_names=frozenset(DomainName.parse(action) for action in form_actions),
    )


def _looking_like(page: PageRecord, brand: Brand | None) -> PageRecord:
    if brand is None:
        return page
    return replace(page, visual_brand_match=VisualBrandMatch(brand_id=brand.id, similarity_ratio=0.93))


def _evidence(
    candidate: Candidate,
    *,
    registered_on: date | None = None,
    page: PageRecord | None = None,
    registrar_name: str | None = None,
) -> Evidence:
    return Evidence(
        candidate_id=candidate.candidate_id,
        registration=RegistrationRecord(
            domain_name=candidate.domain_name,
            registered_on=registered_on,
            registrar_name=registrar_name,
            checked_at=CHECKED_AT,
        ),
        page=page,
    )


def _assess(
    assessor: RuleBasedCandidateAssessor,
    candidate: Candidate,
    evidence: Evidence | None,
    *,
    brand: Brand = EXAMPLE_BANK,
    is_named_in_regulator_warning: bool = False,
) -> Assessment:
    return assessor.assess(
        candidate, brand, evidence, is_named_in_regulator_warning=is_named_in_regulator_warning
    )


def _kinds(assessment: Assessment) -> list[AssessmentReasonKind]:
    return [reason.kind for reason in assessment.reasons]


def _detail(assessment: Assessment, kind: AssessmentReasonKind) -> str:
    return next(reason.detail for reason in assessment.reasons if reason.kind is kind)


def test_a_brand_account_on_an_old_vendor_site_behind_a_challenge_page_is_probably_legitimate(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate(
        "exb-sb.portal.staffvendor.test", matched_text="exb", match_kind=MatchKind.BRAND_IN_SUBDOMAIN
    )
    page = _page(candidate, title="Just a moment...")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2018, 8, 4), page=page))

    assert assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE
    assert _kinds(assessment) == [Kind.BRAND_ONLY_IN_SUBDOMAIN, Kind.LONG_REGISTERED]
    assert [reason.detail for reason in assessment.reasons] == [
        "The brand appears only in a subdomain of staffvendor.test",
        "Registered on 2018-08-04, 8 years before we first saw it",
    ]


def test_a_vendor_page_titled_with_its_own_name_is_probably_legitimate(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebankchile.deskbooking.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)
    page = _page(candidate, title="DeskBooking Software")

    assessment = _assess(
        assessor, candidate, _evidence(candidate, registered_on=date(2006, 3, 15), page=page)
    )

    assert assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE
    assert _kinds(assessment) == [
        Kind.BRAND_ONLY_IN_SUBDOMAIN,
        Kind.LONG_REGISTERED,
        Kind.PAGE_NAMES_ITS_SITE,
    ]
    assert _detail(assessment, Kind.PAGE_NAMES_ITS_SITE) == (
        "The page title \N{LEFT DOUBLE QUOTATION MARK}DeskBooking Software\N{RIGHT DOUBLE QUOTATION MARK} "
        "names deskbooking, not the brand"
    )


def test_a_brand_subdomain_deeper_in_an_old_vendor_site_is_probably_legitimate_before_any_capture(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("highcharts.examplebank.esgreports.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2020, 5, 1)))

    assert assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE
    assert _kinds(assessment) == [Kind.BRAND_ONLY_IN_SUBDOMAIN, Kind.LONG_REGISTERED, Kind.NOT_CAPTURED]


def test_a_brand_name_registered_the_day_we_saw_it_shows_signs_of_phishing(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebank-verify.test")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=FIRST_SEEN_ON))

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _kinds(assessment) == [Kind.NEWLY_REGISTERED, Kind.NOT_CAPTURED]
    assert _detail(assessment, Kind.NEWLY_REGISTERED) == "Registered on 2026-12-09, the day we first saw it"


def test_a_new_name_behind_a_hosting_providers_phishing_warning_shows_signs_of_phishing(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("authentication.td-verificated.test", matched_text="td", brand=TEAL_DOMINION)
    page = _page(candidate, title="Suspected phishing site | Cloudflare")

    assessment = _assess(
        assessor, candidate, _evidence(candidate, registered_on=FIRST_SEEN_ON, page=page), brand=TEAL_DOMINION
    )

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _kinds(assessment) == [Kind.NEWLY_REGISTERED, Kind.PHISHING_WARNING_PAGE]
    assert _detail(assessment, Kind.PHISHING_WARNING_PAGE) == (
        "The page is a hosting provider's phishing warning, titled "
        "\N{LEFT DOUBLE QUOTATION MARK}Suspected phishing site | Cloudflare\N{RIGHT DOUBLE QUOTATION MARK}"
    )


def test_an_old_site_whose_subdomains_spell_out_a_brand_address_shows_signs_of_phishing(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate(
        "www.exampleonline.test.medsupply.test",
        matched_text="exampleonline",
        match_kind=MatchKind.BRAND_IN_SUBDOMAIN,
    )

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2011, 2, 1)))

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _kinds(assessment) == [
        Kind.EMBEDS_OFFICIAL_DOMAIN_NAME,
        Kind.BRAND_ONLY_IN_SUBDOMAIN,
        Kind.LONG_REGISTERED,
        Kind.NOT_CAPTURED,
    ]
    assert _detail(assessment, Kind.EMBEDS_OFFICIAL_DOMAIN_NAME) == (
        "Holds exampleonline.test, which looks like the brand's address, but the site is medsupply.test"
    )


def test_a_brand_named_site_on_a_free_hosting_suffix_shows_signs_of_phishing(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebank-669.freehost.test")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=None))

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _kinds(assessment) == [Kind.BRAND_NAMED_FREE_SITE, Kind.REGISTRATION_UNKNOWN, Kind.NOT_CAPTURED]
    assert _detail(assessment, Kind.BRAND_NAMED_FREE_SITE) == (
        "A site named after the brand on freehost.test, where anyone can make one"
    )
    assert _detail(assessment, Kind.REGISTRATION_UNKNOWN) == (
        "No registration date for examplebank-669.freehost.test"
    )


def test_feeds_that_listed_the_name_are_a_sign_and_the_certificate_sources_are_not(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    listed = _candidate(
        "examplebank-rewards.test",
        sources=frozenset(
            {SightingSource.OPENPHISH, SightingSource.CERTIFICATE_STREAM, SightingSource.PHISHUNT}
        ),
    )
    unlisted = _candidate(
        "examplebank-rewards.test",
        sources=frozenset({SightingSource.CERTIFICATE_STREAM, SightingSource.CRT_SH}),
    )

    assessment = _assess(assessor, listed, None)

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _detail(assessment, Kind.REPORTED_BY_FEED) == "Listed by Phishunt and OpenPhish"
    assert not _assess(assessor, unlisted, None).has_reason(Kind.REPORTED_BY_FEED)


def test_a_regulator_warning_is_a_sign(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("examplebank-invest.test")

    assessment = _assess(assessor, candidate, None, is_named_in_regulator_warning=True)

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _kinds(assessment) == [
        Kind.NAMED_IN_REGULATOR_WARNING,
        Kind.REGISTRATION_UNKNOWN,
        Kind.NOT_CAPTURED,
    ]


@pytest.mark.parametrize(
    ("registered_on", "kind", "detail"),
    [
        (date(2026, 12, 12), Kind.NEWLY_REGISTERED, "Registered on 2026-12-12, 3 days after we first saw it"),
        (date(2026, 12, 8), Kind.NEWLY_REGISTERED, "Registered on 2026-12-08, 1 day before we first saw it"),
        (
            date(2026, 9, 10),
            Kind.NEWLY_REGISTERED,
            "Registered on 2026-09-10, 90 days before we first saw it",
        ),
        (date(2025, 12, 9), Kind.LONG_REGISTERED, "Registered on 2025-12-09, 1 year before we first saw it"),
        (
            date(2018, 12, 10),
            Kind.LONG_REGISTERED,
            "Registered on 2018-12-10, 7 years before we first saw it",
        ),
    ],
)
def test_the_registration_date_counts_when_new_or_long_ago(
    assessor: RuleBasedCandidateAssessor, registered_on: date, kind: AssessmentReasonKind, detail: str
) -> None:
    candidate = _candidate("examplebank-rewards.test")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=registered_on))

    assert _detail(assessment, kind) == detail


@pytest.mark.parametrize("registered_on", [date(2026, 9, 9), date(2025, 12, 10)])
def test_a_registration_between_new_and_long_ago_adds_no_reason(
    assessor: RuleBasedCandidateAssessor, registered_on: date
) -> None:
    candidate = _candidate("examplebank-rewards.test")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=registered_on))

    assert _kinds(assessment) == [Kind.NOT_CAPTURED]
    assert assessment.outcome is AssessmentOutcome.UNCLEAR


def test_the_brands_own_address_in_the_subdomains_is_a_sign(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("www.examplebank.test.attacker.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)

    assessment = _assess(assessor, candidate, None)

    assert _detail(assessment, Kind.EMBEDS_OFFICIAL_DOMAIN_NAME) == (
        "Holds examplebank.test, the brand's own address, but the site is attacker.test"
    )


@pytest.mark.parametrize(
    "name", ["examplebank.co.test", "examplebank-test.attacker.test", "examplebank.test"]
)
def test_a_brand_address_that_is_not_wholly_in_the_subdomains_is_no_sign(
    assessor: RuleBasedCandidateAssessor, name: str
) -> None:
    assessment = _assess(assessor, _candidate(name), None)

    assert not assessment.has_reason(Kind.EMBEDS_OFFICIAL_DOMAIN_NAME)


def test_a_free_site_that_does_not_name_the_brand_is_no_sign(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("examplebank.myshop.freehost.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2015, 1, 1)))

    assert _kinds(assessment) == [Kind.LONG_REGISTERED, Kind.NOT_CAPTURED]
    assert assessment.outcome is AssessmentOutcome.UNCLEAR


@pytest.mark.parametrize(
    ("title", "visual_brand", "detail"),
    [
        (
            "Sign in \N{MIDDLE DOT} Example Bank",
            None,
            "The page has a sign-in form, and its title \N{LEFT DOUBLE QUOTATION MARK}Sign in "
            "\N{MIDDLE DOT} Example Bank\N{RIGHT DOUBLE QUOTATION MARK} names the brand",
        ),
        (
            "EXB online banking",
            None,
            "The page has a sign-in form, and its title "
            "\N{LEFT DOUBLE QUOTATION MARK}EXB online banking\N{RIGHT DOUBLE QUOTATION MARK} names the brand",
        ),
        ("Welcome", EXAMPLE_BANK, "The page has a sign-in form and looks like the brand's"),
    ],
)
def test_a_sign_in_page_under_the_brands_name_or_look_is_a_sign(
    assessor: RuleBasedCandidateAssessor, title: str, visual_brand: Brand | None, detail: str
) -> None:
    candidate = _candidate("examplebank-secure.test")
    page = _looking_like(_page(candidate, title=title, has_login_form=True), visual_brand)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _detail(assessment, Kind.BRAND_SIGN_IN_PAGE) == detail


@pytest.mark.parametrize(
    ("title", "has_login_form", "visual_brand"),
    [
        ("Sign in \N{MIDDLE DOT} Example Bank", False, None),
        ("Sign in \N{MIDDLE DOT} Example Bank", None, None),
        ("Exbibyte calculator", True, None),
        ("Welcome", True, MAPLE_TRUST),
        (None, True, None),
    ],
)
def test_a_page_without_a_sign_in_form_under_the_brands_name_or_look_is_no_sign(
    assessor: RuleBasedCandidateAssessor,
    title: str | None,
    has_login_form: bool | None,
    visual_brand: Brand | None,
) -> None:
    candidate = _candidate("examplebank-secure.test")
    page = _looking_like(_page(candidate, title=title, has_login_form=has_login_form), visual_brand)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert not assessment.has_reason(Kind.BRAND_SIGN_IN_PAGE)


@given(
    separators=st.lists(
        st.sampled_from(["", " ", "-", ".", "_", "\N{MIDDLE DOT}", " | "]), min_size=11, max_size=11
    ),
    is_upper=st.lists(st.booleans(), min_size=11, max_size=11),
    prefix=st.sampled_from(["", "Sign in to ", "Bienvenue \N{EN DASH} "]),
)
def test_a_title_names_the_brand_whatever_its_case_and_punctuation(
    assessor: RuleBasedCandidateAssessor, separators: list[str], is_upper: list[bool], prefix: str
) -> None:
    letters = [
        letter.upper() if upper else letter for letter, upper in zip("examplebank", is_upper, strict=True)
    ]
    title = prefix + "".join(
        letter + separator for letter, separator in zip(letters, separators, strict=True)
    )
    candidate = _candidate("examplebank-secure.test")
    page = _page(candidate, title=title, has_login_form=True)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert assessment.has_reason(Kind.BRAND_SIGN_IN_PAGE)


def test_a_sign_in_form_posting_to_another_site_is_a_sign(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("examplebank-secure.test")
    page = _page(
        candidate,
        title="Welcome",
        has_login_form=True,
        form_actions=("api.examplebank-secure.test", "login.examplebank.test", "collector.test"),
    )

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert _kinds(assessment) == [Kind.FORM_POSTS_ELSEWHERE, Kind.REGISTRATION_UNKNOWN]
    assert _detail(assessment, Kind.FORM_POSTS_ELSEWHERE) == (
        "The page has a sign-in form that posts to collector.test, another site"
    )


def test_forms_posting_to_the_site_itself_or_the_brand_or_without_a_sign_in_form_are_no_sign(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebank-secure.test")
    own_actions = _page(
        candidate,
        title="Welcome",
        has_login_form=True,
        form_actions=("api.examplebank-secure.test", "login.examplebank.test"),
    )
    no_login = _page(candidate, title="Welcome", has_login_form=False, form_actions=("collector.test",))

    for page in (own_actions, no_login):
        assessment = _assess(assessor, candidate, _evidence(candidate, page=page))
        assert not assessment.has_reason(Kind.FORM_POSTS_ELSEWHERE)


def test_a_page_that_ended_on_another_site_shows_no_page_signs(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("examplebank-secure.test")
    page = _page(
        candidate,
        title="Suspected Phishing",
        final_url="https://elsewhere.test/examplebank-secure",
        has_login_form=True,
        form_actions=("collector.test",),
    )
    page = _looking_like(page, EXAMPLE_BANK)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert _kinds(assessment) == [Kind.REGISTRATION_UNKNOWN]
    assert assessment.outcome is AssessmentOutcome.UNCLEAR


def test_a_page_without_a_final_address_counts_as_on_its_own_site(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebank-secure.test")
    page = _page(candidate, title="Suspected Phishing", final_url=None)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert assessment.has_reason(Kind.PHISHING_WARNING_PAGE)


def test_an_old_name_that_leads_on_to_the_brands_site_is_probably_legitimate(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebank-rewards.test")
    page = _page(candidate, title="Example Bank", final_url="https://www.examplebank.test/rewards")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2012, 6, 1), page=page))

    assert assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE
    assert _kinds(assessment) == [Kind.LONG_REGISTERED, Kind.SENDS_TO_BRAND_SITE]
    assert _detail(assessment, Kind.SENDS_TO_BRAND_SITE) == (
        "The page led on to www.examplebank.test, the brand's own site"
    )


def test_a_new_name_that_leads_on_to_the_brands_site_still_shows_signs_of_phishing(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebank-rewards.test")
    page = _page(candidate, title="Example Bank", final_url="https://www.examplebank.test/")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=FIRST_SEEN_ON, page=page))

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _kinds(assessment) == [Kind.NEWLY_REGISTERED, Kind.SENDS_TO_BRAND_SITE]


@pytest.mark.parametrize(
    ("name", "matched_text", "lure_word"),
    [
        ("login.exb.staffvendor.test", "exb", "login"),
        ("auth-exb.staffvendor.test", "exb", "auth"),
        ("secure.portal-examplebank.staffvendor.test", "examplebank", "secure"),
        ("examplebanklogin.staffvendor.test", "examplebank", "login"),
    ],
)
def test_a_lure_word_beside_a_brand_subdomain_leaves_it_unclear(
    assessor: RuleBasedCandidateAssessor, name: str, matched_text: str, lure_word: str
) -> None:
    candidate = _candidate(name, matched_text=matched_text, match_kind=MatchKind.BRAND_IN_SUBDOMAIN)

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2018, 8, 4)))

    assert assessment.outcome is AssessmentOutcome.UNCLEAR
    assert _kinds(assessment) == [
        Kind.BRAND_ONLY_IN_SUBDOMAIN,
        Kind.LONG_REGISTERED,
        Kind.LURE_WORD_BESIDE_BRAND,
        Kind.NOT_CAPTURED,
    ]
    assert _detail(assessment, Kind.LURE_WORD_BESIDE_BRAND) == (
        f"\N{LEFT DOUBLE QUOTATION MARK}{lure_word}\N{RIGHT DOUBLE QUOTATION MARK} sits beside the brand, "
        "a word phishing names often use"
    )


@pytest.mark.parametrize(
    "name",
    ["exb-sb.portal.staffvendor.test", "exb-bank.staffvendor.test", "examplebank.login.staffvendor.test"],
)
def test_words_right_of_the_brand_or_part_of_its_name_are_no_lure(
    assessor: RuleBasedCandidateAssessor, name: str
) -> None:
    candidate = _candidate(name, matched_text="exb", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2018, 8, 4)))

    assert not assessment.has_reason(Kind.LURE_WORD_BESIDE_BRAND)
    assert assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE


def test_a_brand_in_the_registrable_label_is_not_only_in_a_subdomain(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("login.examplebank-verify.test")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2018, 8, 4)))

    assert _kinds(assessment) == [Kind.LONG_REGISTERED, Kind.NOT_CAPTURED]
    assert assessment.outcome is AssessmentOutcome.UNCLEAR


def test_a_short_brand_word_counts_only_as_a_whole_word(assessor: RuleBasedCandidateAssessor) -> None:
    whole = _candidate("exb.calc.test", matched_text="exb", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)
    inside = _candidate("exbibyte.calc.test", matched_text="exb", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)

    whole_assessment = _assess(assessor, whole, _evidence(whole, registered_on=date(2018, 8, 4)))
    inside_assessment = _assess(assessor, inside, _evidence(inside, registered_on=date(2018, 8, 4)))

    assert _detail(whole_assessment, Kind.BRAND_ONLY_IN_SUBDOMAIN) == (
        "The brand appears only in a subdomain of calc.test"
    )
    assert not inside_assessment.has_reason(Kind.BRAND_ONLY_IN_SUBDOMAIN)


@pytest.mark.parametrize(
    ("name", "title"),
    [
        ("examplebank.abc.test", "ABC"),
        ("examplebank.deskbooking.test", "DeskBooking for Example Bank"),
        ("examplebank.deskbooking.test", "Booking desks"),
    ],
)
def test_a_title_names_its_site_only_with_four_letters_and_without_the_brand(
    assessor: RuleBasedCandidateAssessor, name: str, title: str
) -> None:
    candidate = _candidate(name, match_kind=MatchKind.BRAND_IN_SUBDOMAIN)
    page = _page(candidate, title=title)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert not assessment.has_reason(Kind.PAGE_NAMES_ITS_SITE)


def test_a_long_title_is_quoted_short(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("examplebank-secure.test")
    title = "Suspected phishing " + "x" * 100
    page = _page(candidate, title=title)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    quoted = _detail(assessment, Kind.PHISHING_WARNING_PAGE).split("titled ")[1]
    assert len(quoted) == 62
    assert quoted.endswith("\N{HORIZONTAL ELLIPSIS}\N{RIGHT DOUBLE QUOTATION MARK}")


def test_no_evidence_leaves_notes_only(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("examplebank-secure.test")

    assessment = _assess(assessor, candidate, None)

    assert assessment.outcome is AssessmentOutcome.UNCLEAR
    assert [reason.detail for reason in assessment.reasons] == [
        "No registration date for examplebank-secure.test",
        "No page capture yet",
    ]


@pytest.mark.parametrize(
    "registrar_name",
    ["MarkMonitor Inc.", "MarkMonitor International Canada Ltd.", "CSC Corporate Domains, Inc."],
)
def test_a_brand_protection_registrar_makes_an_old_name_probably_legitimate(
    registrar_name: str, assessor: RuleBasedCandidateAssessor
) -> None:
    candidate = _candidate("examplebank-rewards.test")
    page = _page(candidate, title="Example Bank rewards")
    evidence = _evidence(candidate, registered_on=date(2019, 3, 4), page=page, registrar_name=registrar_name)

    assessment = _assess(assessor, candidate, evidence)

    assert assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE
    assert _kinds(assessment) == [Kind.BRAND_PROTECTION_REGISTRAR, Kind.LONG_REGISTERED]
    assert assessment.reasons[0].detail == (
        f"Registered through {registrar_name}, a registrar that manages companies' own names"
    )


def test_an_ordinary_registrar_is_no_reason(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("examplebank-rewards.test")
    evidence = _evidence(candidate, registered_on=date(2019, 3, 4), registrar_name="Example Registrar, Inc.")

    assessment = _assess(assessor, candidate, evidence)

    assert Kind.BRAND_PROTECTION_REGISTRAR not in _kinds(assessment)
    assert assessment.outcome is AssessmentOutcome.UNCLEAR


def test_a_sign_of_phishing_outweighs_a_brand_protection_registrar(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebank-rewards.test", sources=frozenset({SightingSource.OPENPHISH}))
    evidence = _evidence(candidate, registered_on=date(2019, 3, 4), registrar_name="MarkMonitor Inc.")

    assessment = _assess(assessor, candidate, evidence)

    assert assessment.outcome is AssessmentOutcome.PHISHING_SIGNS
    assert _kinds(assessment)[0] is Kind.REPORTED_BY_FEED


def test_the_registrys_page_for_unregistered_names_means_not_registered(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebank-secure.ph")
    (catch_all_sha256,) = REGISTRY_CATCH_ALL_PAGE_SHA256_BY_TLD["ph"]
    page = replace(_page(candidate, title="Redirecting..."), html_sha256=catch_all_sha256)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE
    assert _kinds(assessment) == [Kind.NOT_REGISTERED]
    assert assessment.reasons[0].detail == "Shows the .ph registry's own page for names nobody registered"


@pytest.mark.parametrize(
    ("name", "html_sha256"),
    [
        ("examplebank-secure.ph", "0" * 64),
        ("examplebank-secure.test", next(iter(REGISTRY_CATCH_ALL_PAGE_SHA256_BY_TLD["ph"]))),
    ],
)
def test_only_the_registrys_own_page_under_its_own_domain_means_not_registered(
    name: str, html_sha256: str, assessor: RuleBasedCandidateAssessor
) -> None:
    candidate = _candidate(name)
    page = replace(_page(candidate, title="Redirecting..."), html_sha256=html_sha256)

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert Kind.NOT_REGISTERED not in _kinds(assessment)
    assert Kind.REGISTRATION_UNKNOWN in _kinds(assessment)


def test_a_brand_word_in_a_host_of_a_parked_site_for_sale_is_probably_legitimate(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("login.examplebank.quietharbor.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)
    page = _page(candidate, title="quietharbor.test is available for purchase - Sedo.com")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2024, 6, 1), page=page))

    assert assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE
    assert Kind.HOST_ON_PARKED_SITE in _kinds(assessment)
    assert assessment.reasons[_kinds(assessment).index(Kind.HOST_ON_PARKED_SITE)].detail == (
        "The page offers quietharbor.test for sale: a parked site answers for any name under it"
    )


def test_a_brand_named_site_for_sale_is_not_a_host_on_a_parked_site(
    assessor: RuleBasedCandidateAssessor,
) -> None:
    candidate = _candidate("examplebnak.test", matched_text="examplebnak", match_kind=MatchKind.TYPO)
    page = _page(candidate, title="examplebnak.test is for sale")

    assessment = _assess(assessor, candidate, _evidence(candidate, registered_on=date(2024, 6, 1), page=page))

    assert Kind.HOST_ON_PARKED_SITE not in _kinds(assessment)
    assert assessment.outcome is AssessmentOutcome.UNCLEAR


def test_a_parked_site_for_sale_needs_an_old_registration_too(assessor: RuleBasedCandidateAssessor) -> None:
    candidate = _candidate("login.examplebank.quietharbor.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)
    page = _page(candidate, title="quietharbor.test is available for purchase - Sedo.com")

    assessment = _assess(assessor, candidate, _evidence(candidate, page=page))

    assert Kind.HOST_ON_PARKED_SITE in _kinds(assessment)
    assert assessment.outcome is AssessmentOutcome.UNCLEAR
