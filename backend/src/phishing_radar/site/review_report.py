from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from phishing_radar.assessments.models.assessment import AssessmentOutcome
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.candidates.models.candidate_review import CandidateReview
from phishing_radar.candidates.models.review_summary import (
    ReviewedCandidate,
    ReviewSummary,
    VerdictCounts,
    merge_by_registrable_domain_name,
)
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.training.models.confusion_counts import ConfusionCounts

_FLAGGING_LEVELS: Final = (RiskLevel.HIGH, RiskLevel.MEDIUM)
_NOT_MEASURABLE: Final = "n/a"


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewReport:
    """How the published risk levels and assessments did on the reviewed candidates."""

    names: ReviewSummary
    registrable_domain_names: ReviewSummary
    unpublished_review_count: int
    unreviewed_candidate_count: int

    def describe(self) -> str:
        lines = [
            *_describe_summary("Every reviewed domain name", self.names),
            "",
            *_describe_summary("One per registrable domain name", self.registrable_domain_names),
            "",
            f"Reviews of names no longer published: {self.unpublished_review_count}",
            f"Published candidates not reviewed yet: {self.unreviewed_candidate_count}",
        ]
        return "\n".join(lines)


class ReviewReportBuilder:
    """Builds the review report from the review log and one published ``candidates.json``."""

    def __init__(self, registrable_domain_name_finder: RegistrableDomainNameFinder) -> None:
        self._registrable_domain_name_finder = registrable_domain_name_finder

    def build(
        self, reviews: Sequence[CandidateReview], candidates_file: contract.CandidatesFile
    ) -> ReviewReport:
        record_by_candidate_id: Mapping[CandidateId, contract.CandidateRecord] = {
            CandidateId(record.candidate_id): record for record in candidates_file.candidates
        }
        reviewed_candidates = [
            self._reviewed_candidate(review, record_by_candidate_id[review.candidate_id])
            for review in reviews
            if review.candidate_id in record_by_candidate_id
        ]
        return ReviewReport(
            names=ReviewSummary.summarize(reviewed_candidates),
            registrable_domain_names=ReviewSummary.summarize(
                merge_by_registrable_domain_name(reviewed_candidates)
            ),
            unpublished_review_count=len(reviews) - len(reviewed_candidates),
            unreviewed_candidate_count=len(record_by_candidate_id) - len(reviewed_candidates),
        )

    def _reviewed_candidate(
        self, review: CandidateReview, record: contract.CandidateRecord
    ) -> ReviewedCandidate:
        registrable_domain_name = self._registrable_domain_name_finder.find_registrable_domain_name(
            review.domain_name
        )
        return ReviewedCandidate(
            domain_name=review.domain_name,
            registrable_domain_name=registrable_domain_name or review.domain_name,
            verdict=review.verdict,
            risk_score=record.risk_score,
            risk_level=record.risk_level,
            assessment_outcome=record.assessment.outcome,
            match_kind=record.match_kind,
            brand_id=BrandId(record.brand_id),
        )


def _describe_summary(title: str, summary: ReviewSummary) -> list[str]:
    verdicts = summary.verdicts
    outcomes = summary.verdicts_by_assessment_outcome
    return [
        f"{title}: {verdicts.total} reviewed, {verdicts.judged_count} judged",
        f"  {_describe_counts(verdicts)}",
        *_describe_risk_model(summary),
        *_describe_groups("By risk level", _label_by_value(summary.verdicts_by_risk_level)),
        *_describe_groups("By assessment", _label_by_value(outcomes)),
        f"    {_describe_assessment(outcomes)}",
        *_describe_groups("By match kind", _label_by_value(summary.verdicts_by_match_kind)),
        *_describe_groups("By brand", dict(summary.verdicts_by_brand_id.items())),
    ]


def _describe_risk_model(summary: ReviewSummary) -> list[str]:
    lines = ["  Risk model, judged candidates only:"]
    for level in _FLAGGING_LEVELS:
        confusion = _describe_confusion(summary.count_flagged_at(level))
        lines.append(f"    flagging {_describe_flagged_levels(level)}: {confusion}")
    ranked_right = _percent(summary.ranked_right_share)
    lines.append(f"    a real lookalike outscores a false alarm in {ranked_right} of pairs")
    return lines


def _label_by_value[K: StrEnum](counts_by_key: Mapping[K, VerdictCounts]) -> dict[str, VerdictCounts]:
    return {key.value: counts for key, counts in counts_by_key.items()}


def _describe_groups(title: str, counts_by_label: Mapping[str, VerdictCounts]) -> list[str]:
    return [
        f"  {title}:",
        *(f"    {label:<20} {_describe_counts(counts)}" for label, counts in counts_by_label.items()),
    ]


def _describe_counts(counts: VerdictCounts) -> str:
    real_share = _percent(counts.real_lookalike_share)
    return (
        f"{counts.real_lookalike_count} real, {counts.false_alarm_count} false alarms, "
        f"{counts.undetermined_count} undetermined ({real_share} of judged are real)"
    )


def _describe_flagged_levels(level: RiskLevel) -> str:
    return "HIGH" if level is RiskLevel.HIGH else "HIGH and MEDIUM"


def _describe_confusion(counts: ConfusionCounts) -> str:
    return (
        f"precision {_percent(counts.precision)}, recall {_percent(counts.recall)}, "
        f"accuracy {_percent(counts.accuracy)}, false alarms flagged {_percent(counts.false_positive_rate)} "
        f"(TP {counts.true_positives}, FP {counts.false_positives}, "
        f"FN {counts.false_negatives}, TN {counts.true_negatives})"
    )


def _describe_assessment(verdicts_by_outcome: Mapping[AssessmentOutcome, VerdictCounts]) -> str:
    signs = verdicts_by_outcome[AssessmentOutcome.PHISHING_SIGNS]
    legitimate = verdicts_by_outcome[AssessmentOutcome.PROBABLY_LEGITIMATE]
    false_alarm_share = (
        legitimate.false_alarm_count / legitimate.judged_count if legitimate.judged_count else None
    )
    return (
        f"'signs of phishing' is right {_percent(signs.real_lookalike_share)} of the time, "
        f"'probably legitimate' {_percent(false_alarm_share)}"
    )


def _percent(share: float | None) -> str:
    return _NOT_MEASURABLE if share is None else f"{share:.1%}"
