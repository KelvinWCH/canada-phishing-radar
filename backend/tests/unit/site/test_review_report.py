from datetime import date
from typing import override

import pytest

from phishing_radar.assessments.models.assessment import AssessmentOutcome
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate_review import CandidateReview, ReviewVerdict
from phishing_radar.candidates.models.review_summary import VerdictCounts
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site.review_report import ReviewReport, ReviewReportBuilder
from phishing_radar.training.models.confusion_counts import ConfusionCounts
from tests.examples.published_candidate_examples import make_candidate_record, make_candidates_file
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder

REAL = ReviewVerdict.REAL_LOOKALIKE
FALSE_ALARM = ReviewVerdict.FALSE_ALARM
UNDETERMINED = ReviewVerdict.UNDETERMINED


class PublicSuffixOnlyFinder(RegistrableDomainNameFinder):
    """Treats every name as a public suffix, so none has a registrable part."""

    @override
    def find_registrable_domain_name(self, domain_name: DomainName) -> DomainName | None:
        return None


def review(name: str, verdict: ReviewVerdict) -> CandidateReview:
    return CandidateReview(
        domain_name=DomainName(name),
        verdict=verdict,
        note="Read from the stored evidence",
        reviewer="A. Reviewer",
        reviewed_on=date(2026, 12, 9),
    )


CANDIDATES_FILE = make_candidates_file(
    [
        make_candidate_record(
            "online.exampelbank.test",
            risk_score=0.9,
            risk_level=RiskLevel.HIGH,
            outcome=AssessmentOutcome.PHISHING_SIGNS,
            match_kind=MatchKind.TYPO,
        ),
        make_candidate_record("mail.exampelbank.test", risk_score=0.4, risk_level=RiskLevel.MEDIUM),
        make_candidate_record(
            "examplebank.supplier.test",
            risk_score=0.8,
            risk_level=RiskLevel.HIGH,
            outcome=AssessmentOutcome.PROBABLY_LEGITIMATE,
            match_kind=MatchKind.BRAND_IN_SUBDOMAIN,
        ),
        make_candidate_record(
            "polarpay-park.test", risk_score=0.1, risk_level=RiskLevel.LOW, brand_id="polar-pay"
        ),
        make_candidate_record("examplebank-ca.test", risk_score=0.7, risk_level=RiskLevel.HIGH),
        make_candidate_record("examplebank-new.test", risk_score=0.6, risk_level=RiskLevel.HIGH),
    ]
)
REVIEWS = [
    review("online.exampelbank.test", REAL),
    review("mail.exampelbank.test", REAL),
    review("examplebank.supplier.test", FALSE_ALARM),
    review("polarpay-park.test", FALSE_ALARM),
    review("examplebank-ca.test", UNDETERMINED),
    review("examplebank-gone.test", REAL),
]


def build_report(reviews: list[CandidateReview] = REVIEWS) -> ReviewReport:
    return ReviewReportBuilder(FakeRegistrableDomainNameFinder()).build(reviews, CANDIDATES_FILE)


def test_each_review_takes_its_score_level_and_assessment_from_the_published_candidate() -> None:
    names = build_report().names

    assert names.verdicts == VerdictCounts(real_lookalike_count=2, false_alarm_count=2, undetermined_count=1)
    assert names.count_flagged_at(RiskLevel.HIGH) == ConfusionCounts(
        true_positives=1, false_positives=1, false_negatives=1, true_negatives=1
    )
    assert names.verdicts_by_assessment_outcome[AssessmentOutcome.PHISHING_SIGNS].real_lookalike_count == 1
    assert names.verdicts_by_assessment_outcome[AssessmentOutcome.PROBABLY_LEGITIMATE].false_alarm_count == 1
    assert names.verdicts_by_match_kind[MatchKind.BRAND_IN_SUBDOMAIN].false_alarm_count == 1
    assert names.verdicts_by_brand_id[BrandId("polar-pay")].false_alarm_count == 1


def test_host_names_of_one_registrable_domain_name_count_once() -> None:
    merged = build_report().registrable_domain_names

    assert merged.verdicts == VerdictCounts(real_lookalike_count=1, false_alarm_count=2, undetermined_count=1)
    assert merged.count_flagged_at(RiskLevel.HIGH) == ConfusionCounts(
        true_positives=1, false_positives=1, false_negatives=0, true_negatives=1
    )


def test_a_review_of_a_name_no_longer_published_is_counted_and_left_out() -> None:
    report = build_report()

    assert report.unpublished_review_count == 1
    assert report.names.verdicts.total == 5


def test_published_candidates_without_a_review_are_counted() -> None:
    assert build_report().unreviewed_candidate_count == 1


def test_a_name_with_no_registrable_part_stands_for_itself() -> None:
    report = ReviewReportBuilder(PublicSuffixOnlyFinder()).build(REVIEWS, CANDIDATES_FILE)

    assert report.registrable_domain_names.verdicts == report.names.verdicts


def test_describe_states_precision_recall_and_accuracy_with_their_counts() -> None:
    text = build_report().describe()

    assert "Every reviewed domain name: 5 reviewed, 4 judged" in text
    assert "One per registrable domain name: 4 reviewed, 3 judged" in text
    assert (
        "flagging HIGH: precision 50.0%, recall 50.0%, accuracy 50.0%, false alarms flagged 50.0% "
        "(TP 1, FP 1, FN 1, TN 1)"
    ) in text
    assert "flagging HIGH and MEDIUM: precision 66.7%, recall 100.0%" in text
    assert "a real lookalike outscores a false alarm in 75.0% of pairs" in text
    assert "'signs of phishing' is right 100.0% of the time, 'probably legitimate' 100.0%" in text
    assert "Reviews of names no longer published: 1" in text
    assert "Published candidates not reviewed yet: 1" in text


def test_describe_lists_levels_assessments_match_kinds_and_brands() -> None:
    lines = build_report().describe().splitlines()

    for label in ["high", "medium", "low", "phishing_signs", "unclear", "typo", "combo", "polar-pay"]:
        assert any(line.strip().startswith(label) for line in lines), label


def test_describe_never_prints_a_reviewed_name() -> None:
    text = build_report().describe()

    assert "exampelbank" not in text
    assert ".test" not in text


def test_an_empty_report_says_its_rates_cannot_be_measured() -> None:
    text = build_report(reviews=[]).describe()

    assert "0 reviewed, 0 judged" in text
    assert "precision n/a, recall n/a, accuracy n/a" in text
    assert "Published candidates not reviewed yet: 6" in text


@pytest.mark.parametrize("verdict", list(ReviewVerdict))
def test_one_review_gives_one_candidate_in_both_summaries(verdict: ReviewVerdict) -> None:
    report = build_report(reviews=[review("polarpay-park.test", verdict)])

    assert report.names.verdicts.total == 1
    assert report.registrable_domain_names.verdicts.total == 1
