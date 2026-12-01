import math
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from typing import Final

import pytest

from phishing_radar.assessments.models.assessment import AssessmentReasonKind
from phishing_radar.assessments.rule_based_candidate_assessor import (
    REGISTRY_CATCH_ALL_PAGE_SHA256_BY_TLD,
    RuleBasedCandidateAssessor,
)
from phishing_radar.brands.models.brand import Brand
from phishing_radar.campaigns.models.campaign import SharedSignal, SignalKind
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import Evidence, PageRecord, RegistrationRecord, VisualBrandMatch
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.models.combined_score import (
    NAME_LOG_ODDS_LIMIT,
    AssessedCandidate,
    CombinedScore,
    ScoreSignalKind,
)
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.scoring.rule_based_score_combiner import (
    COMBINED_SCORE_THRESHOLDS,
    PUSH_BY_KIND,
    RuleBasedScoreCombiner,
)
from tests.examples.fictional_brands import EXAMPLE_BANK, MAPLE_TRUST, TEAL_DOMINION

FIRST_SEEN_AT: Final = datetime(2026, 12, 9, 7, 30, tzinfo=UTC)
CHECKED_AT: Final = datetime(2026, 12, 9, 8, 0, tzinfo=UTC)
FIRST_SEEN_ON: Final = FIRST_SEEN_AT.date()
STREAM: Final = frozenset({SightingSource.CERTIFICATE_STREAM})
NAME_SCORE: Final = 0.5
TEAL_WITH_PRODUCT: Final = replace(
    TEAL_DOMINION,
    keywords=frozenset({"tealdominion", "quickweb"}),
    product_words=frozenset({"quickweb"}),
)
Kind = ScoreSignalKind


@pytest.fixture(scope="module")
def assessor(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> RuleBasedCandidateAssessor:
    return RuleBasedCandidateAssessor(fictional_public_suffix_list, confusable_skeleton)


@pytest.fixture(scope="module")
def combiner(fictional_public_suffix_list: PublicSuffixList) -> RuleBasedScoreCombiner:
    return RuleBasedScoreCombiner(fictional_public_suffix_list)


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
    title: str | None = "Welcome",
    final_url: str | None = None,
    looks_like: Brand | None = None,
    html_sha256: str | None = None,
) -> PageRecord:
    return PageRecord(
        candidate_id=candidate.candidate_id,
        captured_at=CHECKED_AT,
        title=title,
        final_url=Url.parse(final_url or f"https://{candidate.domain_name.value}/"),
        has_login_form=False,
        html_sha256=html_sha256,
        visual_brand_match=(
            None if looks_like is None else VisualBrandMatch(brand_id=looks_like.id, similarity_ratio=0.93)
        ),
    )


def _evidence(
    candidate: Candidate,
    *,
    days_before: int | None = None,
    page: PageRecord | None = None,
    registrar_name: str | None = None,
) -> Evidence:
    registered_on: date | None = None
    if days_before is not None:
        registered_on = FIRST_SEEN_ON - timedelta(days=days_before)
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


def _assessed(  # noqa: PLR0913
    assessor: RuleBasedCandidateAssessor,
    candidate: Candidate,
    evidence: Evidence | None = None,
    *,
    brand: Brand = EXAMPLE_BANK,
    name_score: float = NAME_SCORE,
    is_named_in_regulator_warning: bool = False,
) -> AssessedCandidate:
    assessment = assessor.assess(
        candidate, brand, evidence, is_named_in_regulator_warning=is_named_in_regulator_warning
    )
    return AssessedCandidate(
        candidate=candidate, brand=brand, name_score=name_score, assessment=assessment, evidence=evidence
    )


def _combine_one(
    combiner: RuleBasedScoreCombiner, assessed: AssessedCandidate, *shared_signals: SharedSignal
) -> CombinedScore:
    return combiner.combine([assessed], shared_signals)[assessed.candidate_id]


def _kinds(combined: CombinedScore) -> list[ScoreSignalKind]:
    return [signal.kind for signal in combined.signals]


def _detail(combined: CombinedScore, kind: ScoreSignalKind) -> str:
    return next(signal.detail for signal in combined.signals if signal.kind is kind)


def _log_odds(score: float) -> float:
    return math.log(score / (1 - score))


def _shared(kind: SignalKind, *candidates: Candidate, value: str = "a shared value") -> SharedSignal:
    return SharedSignal(
        kind=kind, value=value, candidate_ids=frozenset(candidate.candidate_id for candidate in candidates)
    )


def test_every_kind_has_a_push_raising_kinds_first() -> None:
    pushes = [PUSH_BY_KIND[kind] for kind in ScoreSignalKind]

    assert set(PUSH_BY_KIND) == set(ScoreSignalKind)
    assert pushes == sorted(pushes, key=lambda push: push < 0)
    assert all(push != 0 for push in pushes)


def test_the_combiner_gives_out_its_pushes_in_the_kinds_order_and_its_cut_offs(
    combiner: RuleBasedScoreCombiner,
) -> None:
    assert list(combiner.push_by_kind) == list(ScoreSignalKind)
    assert combiner.push_by_kind == PUSH_BY_KIND
    assert combiner.thresholds is COMBINED_SCORE_THRESHOLDS


@pytest.mark.parametrize(
    "kind",
    [
        Kind.LEADS_TO_BRAND_SITE_AND_OLD,
        Kind.HOST_ON_PARKED_SITE,
        Kind.NOT_REGISTERED,
        Kind.BRAND_PROTECTION_REGISTRAR,
        Kind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME,
    ],
)
def test_each_fact_that_clears_a_name_puts_the_highest_name_score_at_low(kind: ScoreSignalKind) -> None:
    score = 1 / (1 + math.exp(-(NAME_LOG_ODDS_LIMIT + PUSH_BY_KIND[kind])))

    assert COMBINED_SCORE_THRESHOLDS.level_for(score) is RiskLevel.LOW


def test_the_highest_name_score_alone_is_high_and_the_lowest_alone_is_medium() -> None:
    highest = CombinedScore(name_score=1.0, signals=())
    lowest = CombinedScore(name_score=0.0, signals=())

    assert COMBINED_SCORE_THRESHOLDS.level_for(highest.value) is RiskLevel.HIGH
    assert COMBINED_SCORE_THRESHOLDS.level_for(lowest.value) is RiskLevel.MEDIUM


def test_a_candidate_without_facts_keeps_its_held_name_score(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-login.test")

    combined = _combine_one(combiner, _assessed(assessor, candidate, name_score=0.97))

    assert combined.signals == ()
    assert combined.name_score == 0.97
    assert _log_odds(combined.value) == pytest.approx(NAME_LOG_ODDS_LIMIT)


@pytest.mark.parametrize(
    ("days_before", "kind"),
    [
        (-1, Kind.REGISTERED_WITHIN_A_WEEK),
        (0, Kind.REGISTERED_WITHIN_A_WEEK),
        (7, Kind.REGISTERED_WITHIN_A_WEEK),
        (8, Kind.REGISTERED_WITHIN_90_DAYS),
        (90, Kind.REGISTERED_WITHIN_90_DAYS),
    ],
)
def test_a_new_registration_raises_more_within_a_week_of_our_first_sighting(
    assessor: RuleBasedCandidateAssessor,
    combiner: RuleBasedScoreCombiner,
    days_before: int,
    kind: ScoreSignalKind,
) -> None:
    candidate = _candidate("examplebank-login.test")
    evidence = _evidence(candidate, days_before=days_before)

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence))

    assert _kinds(combined) == [kind]
    assert _log_odds(combined.value) == pytest.approx(PUSH_BY_KIND[kind])
    assert _detail(combined, kind).startswith("Registered on ")


def test_a_registration_between_90_days_and_a_year_old_moves_nothing(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-login.test")

    combined = _combine_one(combiner, _assessed(assessor, candidate, _evidence(candidate, days_before=200)))

    assert combined.signals == ()


def test_a_feed_report_a_regulator_warning_and_a_warning_page_each_raise(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate(
        "examplebank-login.test", sources=frozenset({SightingSource.PHISHUNT, SightingSource.OPENPHISH})
    )
    evidence = _evidence(candidate, days_before=200, page=_page(candidate, title="Suspected Phishing"))

    combined = _combine_one(
        combiner, _assessed(assessor, candidate, evidence, is_named_in_regulator_warning=True)
    )

    assert _kinds(combined) == [
        Kind.REPORTED_BY_FEED,
        Kind.NAMED_IN_REGULATOR_WARNING,
        Kind.PHISHING_WARNING_PAGE,
    ]
    assert _log_odds(combined.value) == pytest.approx(3.0 + 3.0 + 2.0)
    assert _detail(combined, Kind.REPORTED_BY_FEED) == "Listed by Phishunt and OpenPhish"


def test_a_screenshot_that_looks_like_the_brand_raises_on_a_page_that_stayed_on_its_own_site(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-login.test")
    evidence = _evidence(candidate, days_before=200, page=_page(candidate, looks_like=EXAMPLE_BANK))

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence))

    assert _kinds(combined) == [Kind.LOOKS_LIKE_THE_BRAND]
    assert _detail(combined, Kind.LOOKS_LIKE_THE_BRAND) == (
        "The page's screenshot looks like Example Bank's own pages (93% similar)"
    )


def test_a_screenshot_that_looks_like_another_brand_or_was_taken_on_the_brands_site_moves_nothing(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-login.test")
    other_brand = _evidence(candidate, days_before=200, page=_page(candidate, looks_like=MAPLE_TRUST))
    on_brand_site = _evidence(
        candidate,
        days_before=200,
        page=_page(candidate, final_url="https://www.examplebank.test/", looks_like=EXAMPLE_BANK),
    )

    assert _combine_one(combiner, _assessed(assessor, candidate, other_brand)).signals == ()
    assert _combine_one(combiner, _assessed(assessor, candidate, on_brand_site)).signals == ()


def test_an_old_registration_lowers_a_combo(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-login.test")

    combined = _combine_one(combiner, _assessed(assessor, candidate, _evidence(candidate, days_before=800)))

    assert _kinds(combined) == [Kind.LONG_REGISTERED]
    assert _log_odds(combined.value) == pytest.approx(-1.0)


@pytest.mark.parametrize("match_kind", [MatchKind.TYPO, MatchKind.HOMOGLYPH, MatchKind.INSERTION])
def test_an_old_registration_says_nothing_good_about_a_misspelling(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner, match_kind: MatchKind
) -> None:
    candidate = _candidate("examplebnak.test", matched_text="examplebnak", match_kind=match_kind)

    combined = _combine_one(combiner, _assessed(assessor, candidate, _evidence(candidate, days_before=800)))

    assert combined.signals == ()


@pytest.mark.parametrize(
    ("name", "match_kind", "detail"),
    [
        (
            "examplebank.example",
            MatchKind.TLD_SWAP,
            "The brand's name on another ending, held for over a year",
        ),
        (
            "examplebank.quietharbor.test",
            MatchKind.BRAND_IN_SUBDOMAIN,
            "The brand only in a subdomain of a site held for over a year",
        ),
    ],
)
def test_an_old_swap_or_subdomain_match_is_lowered_further(
    assessor: RuleBasedCandidateAssessor,
    combiner: RuleBasedScoreCombiner,
    name: str,
    match_kind: MatchKind,
    detail: str,
) -> None:
    candidate = _candidate(name, match_kind=match_kind)

    combined = _combine_one(combiner, _assessed(assessor, candidate, _evidence(candidate, days_before=800)))

    assert _kinds(combined) == [Kind.LONG_REGISTERED, Kind.OLD_SWAP_OR_SUBDOMAIN]
    assert _log_odds(combined.value) == pytest.approx(-1.0 - 1.5)
    assert _detail(combined, Kind.OLD_SWAP_OR_SUBDOMAIN) == detail


def test_a_swap_or_subdomain_match_without_an_old_registration_is_not_lowered(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank.example", match_kind=MatchKind.TLD_SWAP)

    combined = _combine_one(combiner, _assessed(assessor, candidate, _evidence(candidate)))

    assert combined.signals == ()


def test_a_product_word_without_the_brands_own_name_lowers_a_name_that_is_not_new(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("quick-web-hosting.test", matched_text="quick-web", brand=TEAL_WITH_PRODUCT)
    no_date = _assessed(assessor, candidate, _evidence(candidate), brand=TEAL_WITH_PRODUCT)
    old = _assessed(assessor, candidate, _evidence(candidate, days_before=800), brand=TEAL_WITH_PRODUCT)

    combined = _combine_one(combiner, no_date)

    assert _kinds(combined) == [Kind.PRODUCT_WORD_WITHOUT_BRAND]
    assert _log_odds(combined.value) == pytest.approx(-2.5)
    assert _detail(combined, Kind.PRODUCT_WORD_WITHOUT_BRAND) == (
        "\N{LEFT DOUBLE QUOTATION MARK}quickweb\N{RIGHT DOUBLE QUOTATION MARK} without Teal Dominion's own "
        "name, on a name that is not newly registered"
    )
    assert _kinds(_combine_one(combiner, old)) == [Kind.LONG_REGISTERED, Kind.PRODUCT_WORD_WITHOUT_BRAND]


def test_a_newly_registered_name_with_a_product_word_is_not_lowered(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("quickweb-signin.test", matched_text="quickweb", brand=TEAL_WITH_PRODUCT)
    evidence = _evidence(candidate, days_before=3)

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence, brand=TEAL_WITH_PRODUCT))

    assert _kinds(combined) == [Kind.REGISTERED_WITHIN_A_WEEK]


@pytest.mark.parametrize(
    ("name", "matched_text", "brand"),
    [
        ("td-quickweb.test", "quickweb", TEAL_WITH_PRODUCT),
        ("quickweb.td.quietharbor.test", "quickweb", TEAL_WITH_PRODUCT),
        ("tealdominion-quickweb.test", "quickweb", TEAL_WITH_PRODUCT),
        ("quickweb-tealdominion.test", "tealdominion", TEAL_WITH_PRODUCT),
        ("quickweb-hosting.test", "quickweb", replace(TEAL_WITH_PRODUCT, product_words=frozenset())),
    ],
)
def test_a_product_word_beside_the_brands_own_name_or_of_a_brand_without_product_words_is_not_lowered(
    assessor: RuleBasedCandidateAssessor,
    combiner: RuleBasedScoreCombiner,
    name: str,
    matched_text: str,
    brand: Brand,
) -> None:
    candidate = _candidate(name, matched_text=matched_text, brand=brand)

    combined = _combine_one(combiner, _assessed(assessor, candidate, _evidence(candidate), brand=brand))

    assert Kind.PRODUCT_WORD_WITHOUT_BRAND not in _kinds(combined)


def test_an_old_name_that_leads_on_to_the_brands_site_is_cleared(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-rewards.test")
    page = _page(candidate, final_url="https://www.examplebank.test/rewards")
    evidence = _evidence(candidate, days_before=800, page=page)

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence, name_score=1.0))

    assert _kinds(combined) == [Kind.LONG_REGISTERED, Kind.LEADS_TO_BRAND_SITE_AND_OLD]
    assert COMBINED_SCORE_THRESHOLDS.level_for(combined.value) is RiskLevel.LOW
    assert _detail(combined, Kind.LEADS_TO_BRAND_SITE_AND_OLD) == (
        "The page led on to www.examplebank.test, the brand's own site, from a name registered over a year "
        "before we first saw it"
    )


def test_a_redirect_to_the_brands_site_alone_never_lowers(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("secure-examplebank-app.test")
    page = _page(candidate, final_url="https://www.examplebank.test/")
    new = _assessed(assessor, candidate, _evidence(candidate, days_before=2, page=page))
    unknown = _assessed(assessor, candidate, _evidence(candidate, page=page))

    assert _kinds(_combine_one(combiner, new)) == [Kind.REGISTERED_WITHIN_A_WEEK]
    assert _combine_one(combiner, unknown).signals == ()


@pytest.mark.parametrize("days_before", [2, 30, 200, 800])
def test_a_brand_protection_registrar_clears_a_name_however_new(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner, days_before: int
) -> None:
    candidate = _candidate("examplebank-insurance.test")
    evidence = _evidence(candidate, days_before=days_before, registrar_name="MarkMonitor Inc.")

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence, name_score=1.0))

    assert Kind.BRAND_PROTECTION_REGISTRAR in _kinds(combined)
    assert Kind.REGISTERED_WITHIN_A_WEEK not in _kinds(combined)
    assert Kind.REGISTERED_WITHIN_90_DAYS not in _kinds(combined)
    assert COMBINED_SCORE_THRESHOLDS.level_for(combined.value) is RiskLevel.LOW


def test_a_brand_protection_registrars_name_that_looks_like_the_brand_stays_cleared(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-insurance.test")
    page = _page(candidate, looks_like=EXAMPLE_BANK)
    evidence = _evidence(candidate, days_before=200, page=page, registrar_name="CSC Corporate Domains, Inc.")

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence, name_score=1.0))

    assert _kinds(combined) == [Kind.BRAND_PROTECTION_REGISTRAR]
    assert COMBINED_SCORE_THRESHOLDS.level_for(combined.value) is RiskLevel.LOW


def test_a_report_still_raises_a_name_a_brand_protection_registrar_holds(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-insurance.test", sources=frozenset({SightingSource.PHISHUNT}))
    evidence = _evidence(candidate, days_before=200, registrar_name="MarkMonitor Inc.")

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence, name_score=1.0))

    assert _kinds(combined) == [Kind.REPORTED_BY_FEED, Kind.BRAND_PROTECTION_REGISTRAR]
    assert COMBINED_SCORE_THRESHOLDS.level_for(combined.value) is RiskLevel.MEDIUM


def test_a_name_nobody_registered_is_cleared(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-secure.ph")
    (catch_all_sha256,) = REGISTRY_CATCH_ALL_PAGE_SHA256_BY_TLD["ph"]
    evidence = _evidence(
        candidate, page=_page(candidate, title="Redirecting...", html_sha256=catch_all_sha256)
    )

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence, name_score=1.0))

    assert _kinds(combined) == [Kind.NOT_REGISTERED]
    assert COMBINED_SCORE_THRESHOLDS.level_for(combined.value) is RiskLevel.LOW
    assert _detail(combined, Kind.NOT_REGISTERED) == (
        "Shows the .ph registry's own page for names nobody registered"
    )


def test_a_host_on_a_parked_site_is_cleared(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank.quietharbor.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)
    page = _page(candidate, title="quietharbor.test is available for purchase - Sedo.com")
    evidence = _evidence(candidate, page=page)

    combined = _combine_one(combiner, _assessed(assessor, candidate, evidence, name_score=1.0))

    assert _kinds(combined) == [Kind.HOST_ON_PARKED_SITE]
    assert COMBINED_SCORE_THRESHOLDS.level_for(combined.value) is RiskLevel.LOW


def test_the_score_reads_the_assessments_facts_rather_than_finding_them_again(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    candidate = _candidate("examplebank-insurance.test")
    evidence = _evidence(candidate, days_before=800, registrar_name="MarkMonitor Inc.")
    assessed = _assessed(assessor, candidate, evidence)

    combined = _combine_one(combiner, assessed)

    reason_by_kind = {reason.kind: reason for reason in assessed.assessment.reasons}
    assert _detail(combined, Kind.BRAND_PROTECTION_REGISTRAR) == (
        reason_by_kind[AssessmentReasonKind.BRAND_PROTECTION_REGISTRAR].detail
    )
    assert (
        _detail(combined, Kind.LONG_REGISTERED) == reason_by_kind[AssessmentReasonKind.LONG_REGISTERED].detail
    )


def test_a_value_shared_with_a_reported_name_on_another_site_raises(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    reported = _candidate("examplebank-login.test", sources=frozenset({SightingSource.PHISHUNT}))
    quiet = _candidate("examplebank-secure.test")
    assessed = [
        _assessed(assessor, reported, _evidence(reported, days_before=200)),
        _assessed(assessor, quiet, _evidence(quiet, days_before=200)),
    ]

    combined_by_id = combiner.combine(assessed, [_shared(SignalKind.PAGE_TITLE, reported, quiet)])

    quiet_score = combined_by_id[quiet.candidate_id]
    assert _kinds(quiet_score) == [Kind.SHARES_WITH_REPORTED_NAME]
    assert _log_odds(quiet_score.value) == pytest.approx(2.0)
    assert _detail(quiet_score, Kind.SHARES_WITH_REPORTED_NAME) == (
        "Shares a page title with a reported name"
    )
    assert _kinds(combined_by_id[reported.candidate_id]) == [Kind.REPORTED_BY_FEED]


def test_a_value_shared_with_a_new_name_on_another_site_raises_less(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    new = _candidate("examplebank-login.test")
    quiet = _candidate("examplebank-secure.test")
    assessed = [
        _assessed(assessor, new, _evidence(new, days_before=1)),
        _assessed(assessor, quiet, _evidence(quiet, days_before=200)),
    ]

    combined_by_id = combiner.combine(assessed, [_shared(SignalKind.REGISTRAR_PATTERN, new, quiet)])

    quiet_score = combined_by_id[quiet.candidate_id]
    assert _kinds(quiet_score) == [Kind.SHARES_WITH_NEW_NAME]
    assert _log_odds(quiet_score.value) == pytest.approx(1.5)
    assert _detail(quiet_score, Kind.SHARES_WITH_NEW_NAME) == (
        "Shares a registration pattern with a name registered within a week of our first sighting"
    )
    assert _kinds(combined_by_id[new.candidate_id]) == [Kind.REGISTERED_WITHIN_A_WEEK]


def test_two_new_names_that_share_a_value_each_gain_from_the_other(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    first = _candidate("examplebank-pay1.test")
    second = _candidate("examplebank-pay2.test")
    assessed = [
        _assessed(assessor, first, _evidence(first, days_before=1)),
        _assessed(assessor, second, _evidence(second, days_before=1)),
    ]

    combined_by_id = combiner.combine(assessed, [_shared(SignalKind.REGISTRAR_PATTERN, first, second)])

    for candidate in (first, second):
        assert _kinds(combined_by_id[candidate.candidate_id]) == [
            Kind.REGISTERED_WITHIN_A_WEEK,
            Kind.SHARES_WITH_NEW_NAME,
        ]


def test_a_name_linked_to_a_reported_and_a_new_name_keeps_the_reported_link_and_the_first_kind_of_value(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    reported = _candidate("examplebank-login.test", sources=frozenset({SightingSource.OPENPHISH}))
    new = _candidate("examplebank-verify.test")
    quiet = _candidate("examplebank-secure.test")
    assessed = [
        _assessed(assessor, reported, _evidence(reported, days_before=200)),
        _assessed(assessor, new, _evidence(new, days_before=1)),
        _assessed(assessor, quiet, _evidence(quiet, days_before=200)),
    ]
    shared_signals = [
        _shared(SignalKind.PAGE_HASH, reported, quiet, value="html-sha256:" + "a" * 64),
        _shared(SignalKind.IP, reported, quiet, value="192.0.2.10"),
        _shared(SignalKind.PAGE_TITLE, new, quiet),
    ]

    quiet_score = combiner.combine(assessed, shared_signals)[quiet.candidate_id]

    assert _kinds(quiet_score) == [Kind.SHARES_WITH_REPORTED_NAME]
    assert _detail(quiet_score, Kind.SHARES_WITH_REPORTED_NAME) == (
        "Shares a hosting address with a reported name"
    )


def test_host_names_of_one_site_gain_nothing_from_what_they_share(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    new_host = _candidate("examplebank.quietharbor.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)
    other_host = _candidate("www.examplebank.quietharbor.test", match_kind=MatchKind.BRAND_IN_SUBDOMAIN)
    assessed = [
        _assessed(assessor, new_host, _evidence(new_host, days_before=1)),
        _assessed(assessor, other_host, _evidence(other_host, days_before=1)),
    ]

    combined_by_id = combiner.combine(assessed, [_shared(SignalKind.CERTIFICATE, new_host, other_host)])

    for candidate in (new_host, other_host):
        assert _kinds(combined_by_id[candidate.candidate_id]) == [Kind.REGISTERED_WITHIN_A_WEEK]


def test_a_shared_value_with_names_that_are_neither_reported_nor_new_or_not_assessed_moves_nothing(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    quiet = _candidate("examplebank-secure.test")
    other = _candidate("examplebank-portal.test")
    not_assessed = _candidate("examplebank-login.test", sources=frozenset({SightingSource.PHISHUNT}))
    assessed = [
        _assessed(assessor, quiet, _evidence(quiet, days_before=200)),
        _assessed(assessor, other, _evidence(other, days_before=200)),
    ]
    shared_signals = [
        _shared(SignalKind.PAGE_TITLE, quiet, other),
        _shared(SignalKind.IP, quiet, not_assessed, value="192.0.2.10"),
    ]

    combined_by_id = combiner.combine(assessed, shared_signals)

    assert set(combined_by_id) == {quiet.candidate_id, other.candidate_id}
    assert all(combined.signals == () for combined in combined_by_id.values())


def test_a_link_never_passes_on_what_another_link_gave(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    reported = _candidate("examplebank-login.test", sources=frozenset({SightingSource.PHISHUNT}))
    middle = _candidate("examplebank-secure.test")
    far = _candidate("examplebank-portal.test")
    assessed = [
        _assessed(assessor, reported, _evidence(reported, days_before=200)),
        _assessed(assessor, middle, _evidence(middle, days_before=200)),
        _assessed(assessor, far, _evidence(far, days_before=200)),
    ]
    shared_signals = [
        _shared(SignalKind.PAGE_TITLE, reported, middle),
        _shared(SignalKind.IP, middle, far, value="192.0.2.10"),
    ]

    combined_by_id = combiner.combine(assessed, shared_signals)

    assert _kinds(combined_by_id[middle.candidate_id]) == [Kind.SHARES_WITH_REPORTED_NAME]
    assert combined_by_id[far.candidate_id].signals == ()


def test_a_cleared_name_gains_nothing_from_a_value_it_shares_with_a_new_name(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    new = _candidate("examplebank-login.test")
    own = _candidate("examplebank-insurance.test")
    assessed = [
        _assessed(assessor, new, _evidence(new, days_before=1)),
        _assessed(
            assessor, own, _evidence(own, days_before=800, registrar_name="MarkMonitor Inc."), name_score=1.0
        ),
    ]

    combined_by_id = combiner.combine(assessed, [_shared(SignalKind.IP, new, own)])

    assert _kinds(combined_by_id[own.candidate_id]) == [Kind.LONG_REGISTERED, Kind.BRAND_PROTECTION_REGISTRAR]
    assert COMBINED_SCORE_THRESHOLDS.level_for(combined_by_id[own.candidate_id].value) is RiskLevel.LOW
    assert _kinds(combined_by_id[new.candidate_id]) == [Kind.REGISTERED_WITHIN_A_WEEK]


def _held(
    assessor: RuleBasedCandidateAssessor, candidate: Candidate, *, brand: Brand = EXAMPLE_BANK
) -> AssessedCandidate:
    evidence = _evidence(candidate, days_before=800, registrar_name="MarkMonitor Inc.")
    return _assessed(assessor, candidate, evidence, brand=brand)


@pytest.mark.parametrize("days_before", [None, 1])
def test_a_name_on_one_certificate_with_a_name_the_brand_holds_through_its_registrar_is_cleared(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner, days_before: int | None
) -> None:
    held = _candidate("examplebank-insurance.test")
    swap = _candidate("examplebank.example", matched_text="examplebank", match_kind=MatchKind.TLD_SWAP)
    assessed_swap = _assessed(assessor, swap, _evidence(swap, days_before=days_before), name_score=1.0)

    combined_by_id = combiner.combine(
        [_held(assessor, held), assessed_swap], [_shared(SignalKind.CERTIFICATE, held, swap)]
    )

    swap_score = combined_by_id[swap.candidate_id]
    assert _kinds(swap_score) == [Kind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME]
    assert COMBINED_SCORE_THRESHOLDS.level_for(swap_score.value) is RiskLevel.LOW
    assert _detail(swap_score, Kind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME) == (
        "Shares a certificate with another Example Bank name that a brand-protection registrar holds"
    )
    assert _kinds(combined_by_id[held.candidate_id]) == [
        Kind.LONG_REGISTERED,
        Kind.BRAND_PROTECTION_REGISTRAR,
    ]


def test_a_tied_name_gains_nothing_from_a_reported_name_on_the_certificate_and_a_report_still_raises(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    held = _candidate("examplebank-insurance.test")
    reported = _candidate("examplebank-login.test", sources=frozenset({SightingSource.PHISHUNT}))
    quiet = _candidate("examplebank-secure.test")
    assessed = [
        _held(assessor, held),
        _assessed(assessor, reported, _evidence(reported)),
        _assessed(assessor, quiet, _evidence(quiet)),
    ]

    combined_by_id = combiner.combine(assessed, [_shared(SignalKind.CERTIFICATE, held, reported, quiet)])

    assert _kinds(combined_by_id[quiet.candidate_id]) == [Kind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME]
    reported_score = combined_by_id[reported.candidate_id]
    assert _kinds(reported_score) == [Kind.REPORTED_BY_FEED, Kind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME]
    assert COMBINED_SCORE_THRESHOLDS.level_for(reported_score.value) is RiskLevel.MEDIUM


def test_another_brands_held_name_a_host_of_the_same_site_or_another_shared_value_clears_nothing(
    assessor: RuleBasedCandidateAssessor, combiner: RuleBasedScoreCombiner
) -> None:
    other_brand_held = _candidate("mapletrust-insurance.test", matched_text="mapletrust", brand=MAPLE_TRUST)
    same_site_held = _candidate("examplebank-insurance.test")
    same_site_host = _candidate("login.examplebank-insurance.test")
    by_address = _candidate("examplebank-secure.test")
    assessed = [
        _held(assessor, other_brand_held, brand=MAPLE_TRUST),
        _held(assessor, same_site_held),
        _assessed(assessor, same_site_host, _evidence(same_site_host)),
        _assessed(assessor, by_address, _evidence(by_address)),
    ]

    combined_by_id = combiner.combine(
        assessed,
        [
            _shared(SignalKind.CERTIFICATE, other_brand_held, by_address, value="certificate one"),
            _shared(SignalKind.CERTIFICATE, same_site_held, same_site_host, value="certificate two"),
            _shared(SignalKind.IP, same_site_held, by_address, value="192.0.2.10"),
        ],
    )

    assert Kind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME not in _kinds(combined_by_id[by_address.candidate_id])
    assert Kind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME not in _kinds(
        combined_by_id[same_site_host.candidate_id]
    )
