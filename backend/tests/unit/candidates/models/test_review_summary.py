import pytest

from phishing_radar.assessments.models.assessment import AssessmentOutcome
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate_review import ReviewVerdict
from phishing_radar.candidates.models.review_summary import (
    ReviewedCandidate,
    ReviewSummary,
    VerdictCounts,
    merge_by_registrable_domain_name,
)
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.training.models.confusion_counts import ConfusionCounts

REAL = ReviewVerdict.REAL_LOOKALIKE
FALSE_ALARM = ReviewVerdict.FALSE_ALARM
UNDETERMINED = ReviewVerdict.UNDETERMINED
EXAMPLE_BANK = BrandId("example-bank")
POLAR_PAY = BrandId("polar-pay")


def reviewed(  # noqa: PLR0913
    name: str,
    verdict: ReviewVerdict,
    score: float,
    *,
    registrable: str | None = None,
    outcome: AssessmentOutcome = AssessmentOutcome.UNCLEAR,
    match_kind: MatchKind = MatchKind.COMBO,
    brand_id: BrandId = EXAMPLE_BANK,
) -> ReviewedCandidate:
    level = RiskLevel.HIGH if score >= 0.8 else RiskLevel.MEDIUM if score >= 0.5 else RiskLevel.LOW
    return ReviewedCandidate(
        domain_name=DomainName(name),
        registrable_domain_name=DomainName(registrable or name),
        verdict=verdict,
        risk_score=score,
        risk_level=level,
        assessment_outcome=outcome,
        match_kind=match_kind,
        brand_id=brand_id,
    )


REVIEWED = [
    reviewed("examplebank-login.test", REAL, 0.9, outcome=AssessmentOutcome.PHISHING_SIGNS),
    reviewed("examplebank-verify.test", REAL, 0.6, outcome=AssessmentOutcome.PHISHING_SIGNS),
    reviewed("examp1ebank.test", REAL, 0.2, match_kind=MatchKind.TYPO),
    reviewed("examplebank.supplier.test", FALSE_ALARM, 0.95, outcome=AssessmentOutcome.PROBABLY_LEGITIMATE),
    reviewed("polarpay-park.test", FALSE_ALARM, 0.6, brand_id=POLAR_PAY),
    reviewed("polarpay-shop.test", FALSE_ALARM, 0.1, brand_id=POLAR_PAY),
    reviewed("examplebank-ca.test", UNDETERMINED, 0.85),
]
SUMMARY = ReviewSummary.summarize(REVIEWED)


def test_verdict_counts_separate_judged_from_undetermined() -> None:
    counts = SUMMARY.verdicts

    assert counts == VerdictCounts(real_lookalike_count=3, false_alarm_count=3, undetermined_count=1)
    assert counts.judged_count == 6
    assert counts.total == 7
    assert counts.real_lookalike_share == pytest.approx(0.5)


def test_real_lookalike_share_is_none_when_nothing_was_judged() -> None:
    assert VerdictCounts.count([UNDETERMINED]).real_lookalike_share is None


def test_verdict_counts_cannot_be_negative() -> None:
    with pytest.raises(InvalidValueError):
        VerdictCounts(real_lookalike_count=-1, false_alarm_count=0, undetermined_count=0)


def test_every_risk_level_has_counts_highest_first() -> None:
    by_level = SUMMARY.verdicts_by_risk_level

    assert list(by_level) == [RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW]
    assert by_level[RiskLevel.HIGH] == VerdictCounts(
        real_lookalike_count=1, false_alarm_count=1, undetermined_count=1
    )
    assert by_level[RiskLevel.MEDIUM] == VerdictCounts(
        real_lookalike_count=1, false_alarm_count=1, undetermined_count=0
    )
    assert by_level[RiskLevel.LOW] == VerdictCounts(
        real_lookalike_count=1, false_alarm_count=1, undetermined_count=0
    )


def test_every_assessment_outcome_has_counts_even_at_zero() -> None:
    summary = ReviewSummary.summarize([reviewed("examplebank-login.test", REAL, 0.9)])

    assert list(summary.verdicts_by_assessment_outcome) == list(AssessmentOutcome)
    assert summary.verdicts_by_assessment_outcome[AssessmentOutcome.PHISHING_SIGNS].total == 0
    assert summary.verdicts_by_assessment_outcome[AssessmentOutcome.UNCLEAR].real_lookalike_count == 1


def test_match_kinds_and_brands_are_listed_largest_first() -> None:
    assert list(SUMMARY.verdicts_by_match_kind) == [MatchKind.COMBO, MatchKind.TYPO]
    assert list(SUMMARY.verdicts_by_brand_id) == [EXAMPLE_BANK, POLAR_PAY]
    assert SUMMARY.verdicts_by_brand_id[POLAR_PAY] == VerdictCounts(
        real_lookalike_count=0, false_alarm_count=2, undetermined_count=0
    )


def test_flagging_high_counts_only_judged_candidates() -> None:
    assert SUMMARY.count_flagged_at(RiskLevel.HIGH) == ConfusionCounts(
        true_positives=1, false_positives=1, false_negatives=2, true_negatives=2
    )


def test_flagging_medium_flags_high_as_well() -> None:
    assert SUMMARY.count_flagged_at(RiskLevel.MEDIUM) == ConfusionCounts(
        true_positives=2, false_positives=2, false_negatives=1, true_negatives=1
    )


def test_flagging_low_flags_every_judged_candidate() -> None:
    counts = SUMMARY.count_flagged_at(RiskLevel.LOW)

    assert counts == ConfusionCounts(true_positives=3, false_positives=3, false_negatives=0, true_negatives=0)


def test_ranked_right_share_counts_pairs_where_the_real_lookalike_scores_higher() -> None:
    assert SUMMARY.ranked_right_share == pytest.approx(4.5 / 9)


def test_ranked_right_share_is_one_when_every_real_lookalike_outscores_every_false_alarm() -> None:
    summary = ReviewSummary.summarize(
        [reviewed("examplebank-login.test", REAL, 0.7), reviewed("polarpay-park.test", FALSE_ALARM, 0.3)]
    )

    assert summary.ranked_right_share == 1.0


def test_ranked_right_share_needs_both_verdicts() -> None:
    summary = ReviewSummary.summarize([reviewed("examplebank-login.test", REAL, 0.7)])

    assert summary.ranked_right_share is None


def test_an_empty_summary_has_zero_counts_and_no_rates() -> None:
    summary = ReviewSummary.summarize([])

    assert summary.verdicts.total == 0
    assert summary.count_flagged_at(RiskLevel.HIGH).precision is None
    assert summary.ranked_right_share is None


def test_a_reviewed_candidate_must_sit_within_its_registrable_domain_name() -> None:
    with pytest.raises(InvalidValueError):
        reviewed("login.examplebank.test", REAL, 0.9, registrable="polarpay.test")


def test_merging_keeps_one_candidate_per_registrable_domain_name_with_its_highest_score() -> None:
    merged = merge_by_registrable_domain_name(
        [
            reviewed(
                "exampelbank.test", REAL, 0.1, registrable="exampelbank.test", match_kind=MatchKind.TYPO
            ),
            reviewed("online.exampelbank.test", REAL, 0.9, registrable="exampelbank.test"),
            reviewed("mail.exampelbank.test", REAL, 0.6, registrable="exampelbank.test"),
            reviewed("polarpay-park.test", FALSE_ALARM, 0.3, brand_id=POLAR_PAY),
        ]
    )

    assert [candidate.domain_name.value for candidate in merged] == ["exampelbank.test", "polarpay-park.test"]
    assert merged[0].risk_score == 0.9
    assert merged[0].risk_level is RiskLevel.HIGH
    assert merged[0].match_kind is MatchKind.COMBO
    assert merged[0].verdict is REAL


def test_a_merged_group_is_real_if_any_of_its_names_is() -> None:
    merged = merge_by_registrable_domain_name(
        [
            reviewed("www.hosting.test", FALSE_ALARM, 0.9, registrable="hosting.test"),
            reviewed("examplebank.com.hosting.test", REAL, 0.5, registrable="hosting.test"),
            reviewed("shop.hosting.test", UNDETERMINED, 0.4, registrable="hosting.test"),
        ]
    )

    assert [candidate.verdict for candidate in merged] == [REAL]


def test_a_merged_group_is_a_false_alarm_only_if_all_of_its_names_are() -> None:
    merged = merge_by_registrable_domain_name(
        [
            reviewed("a.hosting.test", FALSE_ALARM, 0.9, registrable="hosting.test"),
            reviewed("b.hosting.test", UNDETERMINED, 0.5, registrable="hosting.test"),
            reviewed("a.supplier.test", FALSE_ALARM, 0.9, registrable="supplier.test"),
            reviewed("b.supplier.test", FALSE_ALARM, 0.5, registrable="supplier.test"),
        ]
    )

    assert [candidate.verdict for candidate in merged] == [UNDETERMINED, FALSE_ALARM]


def test_a_merged_group_takes_its_strongest_assessment() -> None:
    merged = merge_by_registrable_domain_name(
        [
            reviewed(
                "a.supplier.test",
                FALSE_ALARM,
                0.9,
                registrable="supplier.test",
                outcome=AssessmentOutcome.PROBABLY_LEGITIMATE,
            ),
            reviewed("b.supplier.test", FALSE_ALARM, 0.5, registrable="supplier.test"),
            reviewed(
                "c.supplier.test",
                FALSE_ALARM,
                0.2,
                registrable="supplier.test",
                outcome=AssessmentOutcome.PHISHING_SIGNS,
            ),
        ]
    )

    assert merged[0].assessment_outcome is AssessmentOutcome.PHISHING_SIGNS


def test_merging_breaks_score_ties_by_name() -> None:
    merged = merge_by_registrable_domain_name(
        [
            reviewed(
                "b.exampelbank.test", REAL, 0.9, registrable="exampelbank.test", match_kind=MatchKind.TYPO
            ),
            reviewed("a.exampelbank.test", REAL, 0.9, registrable="exampelbank.test"),
        ]
    )

    assert merged[0].match_kind is MatchKind.COMBO
