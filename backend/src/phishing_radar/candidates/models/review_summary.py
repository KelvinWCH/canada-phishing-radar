from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final, Self

from phishing_radar.assessments.models.assessment import AssessmentOutcome
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate_review import ReviewVerdict
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_ratio
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.training.models.confusion_counts import ConfusionCounts

_LEVELS_HIGHEST_FIRST: Final = (RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW)
_OUTCOMES_STRONGEST_FIRST: Final = (
    AssessmentOutcome.PHISHING_SIGNS,
    AssessmentOutcome.UNCLEAR,
    AssessmentOutcome.PROBABLY_LEGITIMATE,
)
_VERDICTS_STRONGEST_FIRST: Final = (
    ReviewVerdict.REAL_LOOKALIKE,
    ReviewVerdict.UNDETERMINED,
    ReviewVerdict.FALSE_ALARM,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewedCandidate:
    """A candidate as it was published, beside the verdict a reviewer gave it."""

    domain_name: DomainName
    registrable_domain_name: DomainName
    verdict: ReviewVerdict
    risk_score: float
    risk_level: RiskLevel
    assessment_outcome: AssessmentOutcome
    match_kind: MatchKind
    brand_id: BrandId

    def __post_init__(self) -> None:
        require_ratio(self.risk_score, field_name="risk_score")
        if not self.domain_name.is_within(self.registrable_domain_name):
            raise InvalidValueError("a reviewed candidate's name must sit within its registrable domain name")


@dataclass(frozen=True, slots=True, kw_only=True)
class VerdictCounts:
    """How many candidates got each verdict."""

    real_lookalike_count: int
    false_alarm_count: int
    undetermined_count: int

    def __post_init__(self) -> None:
        if min(self.real_lookalike_count, self.false_alarm_count, self.undetermined_count) < 0:
            raise InvalidValueError("verdict counts can't be negative")

    @classmethod
    def count(cls, verdicts: Iterable[ReviewVerdict]) -> Self:
        listed = list(verdicts)
        return cls(
            real_lookalike_count=listed.count(ReviewVerdict.REAL_LOOKALIKE),
            false_alarm_count=listed.count(ReviewVerdict.FALSE_ALARM),
            undetermined_count=listed.count(ReviewVerdict.UNDETERMINED),
        )

    @property
    def judged_count(self) -> int:
        return self.real_lookalike_count + self.false_alarm_count

    @property
    def total(self) -> int:
        return self.judged_count + self.undetermined_count

    @property
    def real_lookalike_share(self) -> float | None:
        return self.real_lookalike_count / self.judged_count if self.judged_count else None


_NO_VERDICTS: Final = VerdictCounts(real_lookalike_count=0, false_alarm_count=0, undetermined_count=0)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewSummary:
    """Verdict counts for a set of reviewed candidates, split by what the pipeline said about them."""

    verdicts: VerdictCounts
    verdicts_by_risk_level: Mapping[RiskLevel, VerdictCounts]
    verdicts_by_assessment_outcome: Mapping[AssessmentOutcome, VerdictCounts]
    verdicts_by_match_kind: Mapping[MatchKind, VerdictCounts]
    verdicts_by_brand_id: Mapping[BrandId, VerdictCounts]
    ranked_right_share: float | None

    @classmethod
    def summarize(cls, reviewed_candidates: Sequence[ReviewedCandidate]) -> Self:
        by_risk_level = _count_by(
            reviewed_candidates, [reviewed.risk_level for reviewed in reviewed_candidates]
        )
        by_outcome = _count_by(
            reviewed_candidates, [reviewed.assessment_outcome for reviewed in reviewed_candidates]
        )
        return cls(
            verdicts=VerdictCounts.count(reviewed.verdict for reviewed in reviewed_candidates),
            verdicts_by_risk_level={
                level: by_risk_level.get(level, _NO_VERDICTS) for level in _LEVELS_HIGHEST_FIRST
            },
            verdicts_by_assessment_outcome={
                outcome: by_outcome.get(outcome, _NO_VERDICTS) for outcome in AssessmentOutcome
            },
            verdicts_by_match_kind=_count_by(
                reviewed_candidates, [reviewed.match_kind for reviewed in reviewed_candidates]
            ),
            verdicts_by_brand_id=_count_by(
                reviewed_candidates, [reviewed.brand_id for reviewed in reviewed_candidates]
            ),
            ranked_right_share=_measure_ranked_right_share(reviewed_candidates),
        )

    def count_flagged_at(self, level: RiskLevel) -> ConfusionCounts:
        flagged_levels = _LEVELS_HIGHEST_FIRST[: _LEVELS_HIGHEST_FIRST.index(level) + 1]
        flagged = [self.verdicts_by_risk_level[flagged_level] for flagged_level in flagged_levels]
        true_positive_count = sum(counts.real_lookalike_count for counts in flagged)
        false_positive_count = sum(counts.false_alarm_count for counts in flagged)
        return ConfusionCounts(
            true_positives=true_positive_count,
            false_positives=false_positive_count,
            false_negatives=self.verdicts.real_lookalike_count - true_positive_count,
            true_negatives=self.verdicts.false_alarm_count - false_positive_count,
        )


def merge_by_registrable_domain_name(
    reviewed_candidates: Iterable[ReviewedCandidate],
) -> list[ReviewedCandidate]:
    """One reviewed candidate per registrable domain name, so one owner's many host names count once."""
    groups: dict[DomainName, list[ReviewedCandidate]] = defaultdict(list)
    for reviewed in reviewed_candidates:
        groups[reviewed.registrable_domain_name].append(reviewed)
    merged: list[ReviewedCandidate] = []
    for registrable_domain_name, group in groups.items():
        top = min(group, key=lambda reviewed: (-reviewed.risk_score, reviewed.domain_name.value))
        merged.append(
            replace(
                top,
                domain_name=registrable_domain_name,
                verdict=_first_present(_VERDICTS_STRONGEST_FIRST, {reviewed.verdict for reviewed in group}),
                assessment_outcome=_first_present(
                    _OUTCOMES_STRONGEST_FIRST, {reviewed.assessment_outcome for reviewed in group}
                ),
            )
        )
    return merged


def _first_present[T](ordered: Sequence[T], present: set[T]) -> T:
    return next(item for item in ordered if item in present)


def _count_by[K](
    reviewed_candidates: Sequence[ReviewedCandidate], keys: Sequence[K]
) -> dict[K, VerdictCounts]:
    verdicts_by_key: dict[K, list[ReviewVerdict]] = defaultdict(list)
    for reviewed, key in zip(reviewed_candidates, keys, strict=True):
        verdicts_by_key[key].append(reviewed.verdict)
    largest_first = sorted(verdicts_by_key.items(), key=lambda item: (-len(item[1]), str(item[0])))
    return {key: VerdictCounts.count(verdicts) for key, verdicts in largest_first}


def _measure_ranked_right_share(reviewed_candidates: Sequence[ReviewedCandidate]) -> float | None:
    real_scores = _scores_with(reviewed_candidates, ReviewVerdict.REAL_LOOKALIKE)
    false_alarm_scores = _scores_with(reviewed_candidates, ReviewVerdict.FALSE_ALARM)
    if not real_scores or not false_alarm_scores:
        return None
    points = 0.0
    for real_score in real_scores:
        for false_alarm_score in false_alarm_scores:
            if real_score > false_alarm_score:
                points += 1.0
            elif real_score == false_alarm_score:
                points += 0.5
    return points / (len(real_scores) * len(false_alarm_scores))


def _scores_with(reviewed_candidates: Sequence[ReviewedCandidate], verdict: ReviewVerdict) -> list[float]:
    return [reviewed.risk_score for reviewed in reviewed_candidates if reviewed.verdict is verdict]
