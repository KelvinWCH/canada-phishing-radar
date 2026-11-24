from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import date
from typing import Final

from phishing_radar.candidates.interfaces.candidate_review_log import CandidateReviewLog
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.candidates.models.candidate_review import CandidateReview, ReviewFinding, ReviewVerdict
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.published_candidate import PublishedCandidate
from phishing_radar.site.publishing_window import PublishingWindow

REVIEWER_LABEL: Final = "Checked by hand against the stored evidence"
_LEVELS_HIGHEST_FIRST: Final = (RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW)
_BACKFILL_ONLY: Final = frozenset({SightingSource.CERTIFICATE_BACKFILL})


class ReviewsFileBuilder:
    """Counts the review log's verdicts and findings and sets them beside the published candidates."""

    def __init__(
        self,
        *,
        review_log: CandidateReviewLog,
        registrable_domain_name_finder: RegistrableDomainNameFinder,
        fine_tuning: contract.ReviewsFineTuning | None,
    ) -> None:
        self._review_log = review_log
        self._registrable_domain_name_finder = registrable_domain_name_finder
        self._fine_tuning = fine_tuning

    def build(
        self, candidates: Sequence[PublishedCandidate], window: PublishingWindow, model_version: str
    ) -> contract.ReviewsFile | None:
        reviews = self._review_log.find_all()
        if not reviews:
            return None
        review_by_candidate_id = {review.candidate_id: review for review in reviews}
        published_reviews = [
            (candidate, review_by_candidate_id[candidate.candidate_id])
            for candidate in candidates
            if candidate.candidate_id in review_by_candidate_id
        ]
        reviewed_on = sorted(review.reviewed_on for review in reviews)
        return contract.ReviewsFile(
            generated_at=window.generated_at,
            model_version=model_version,
            reviewers=[REVIEWER_LABEL],
            first_reviewed_on=reviewed_on[0],
            last_reviewed_on=reviewed_on[-1],
            names=_count_verdicts(review.verdict for review in reviews),
            registrable_domain_names=_count_verdicts(self._verdict_by_registrable(reviews).values()),
            published_names=len(published_reviews),
            findings=self._count_findings(reviews),
            is_score_combined=any(candidate.combined_score is not None for candidate in candidates),
            published_levels=_count_levels(published_reviews, lambda candidate: candidate.risk_level),
            name_levels=_count_levels(published_reviews, lambda candidate: candidate.name_level),
            days=self._days(candidates, review_by_candidate_id, window),
            fine_tuning=self._fine_tuning,
        )

    def _registrable(self, domain_name: DomainName) -> DomainName:
        registrable = self._registrable_domain_name_finder.find_registrable_domain_name(domain_name)
        return registrable or domain_name

    def _verdict_by_registrable(self, reviews: Iterable[CandidateReview]) -> dict[DomainName, ReviewVerdict]:
        verdicts_by_registrable: dict[DomainName, set[ReviewVerdict]] = defaultdict(set)
        for review in reviews:
            verdicts_by_registrable[self._registrable(review.domain_name)].add(review.verdict)
        return {
            registrable: _merge_verdicts(verdicts)
            for registrable, verdicts in verdicts_by_registrable.items()
        }

    def _count_findings(self, reviews: Sequence[CandidateReview]) -> list[contract.ReviewFindingCount]:
        names_by_finding: dict[ReviewFinding, list[DomainName]] = defaultdict(list)
        for review in reviews:
            if review.finding is not None:
                names_by_finding[review.finding].append(review.domain_name)
        counts = [
            contract.ReviewFindingCount(
                finding=finding,
                verdict="real_lookalike"
                if finding.verdict is ReviewVerdict.REAL_LOOKALIKE
                else "false_alarm",
                names=len(names),
                registrable_domain_names=len({self._registrable(name) for name in names}),
            )
            for finding, names in names_by_finding.items()
        ]
        return sorted(
            counts, key=lambda count: (count.verdict != "real_lookalike", -count.names, count.finding)
        )

    def _days(
        self,
        candidates: Sequence[PublishedCandidate],
        review_by_candidate_id: Mapping[CandidateId, CandidateReview],
        window: PublishingWindow,
    ) -> list[contract.ReviewDay]:
        candidates_by_day: dict[date, list[PublishedCandidate]] = defaultdict(list)
        for candidate in candidates:
            candidates_by_day[candidate.candidate.first_seen_at.date()].append(candidate)
        days: list[contract.ReviewDay] = []
        for day in window.dates:
            day_candidates = candidates_by_day.get(day, [])
            days.append(
                contract.ReviewDay(
                    date=day,
                    candidates=len(day_candidates),
                    certificate_backfill_candidates=sum(
                        candidate.candidate.sources == _BACKFILL_ONLY for candidate in day_candidates
                    ),
                    verdicts=_count_verdicts(
                        review_by_candidate_id[candidate.candidate_id].verdict
                        for candidate in day_candidates
                        if candidate.candidate_id in review_by_candidate_id
                    ),
                )
            )
        return days


def _count_verdicts(verdicts: Iterable[ReviewVerdict]) -> contract.ReviewVerdictCounts:
    counts = Counter(verdicts)
    return contract.ReviewVerdictCounts(
        real_lookalike=counts[ReviewVerdict.REAL_LOOKALIKE],
        false_alarm=counts[ReviewVerdict.FALSE_ALARM],
        undetermined=counts[ReviewVerdict.UNDETERMINED],
    )


def _merge_verdicts(verdicts: set[ReviewVerdict]) -> ReviewVerdict:
    if ReviewVerdict.REAL_LOOKALIKE in verdicts:
        return ReviewVerdict.REAL_LOOKALIKE
    if verdicts == {ReviewVerdict.FALSE_ALARM}:
        return ReviewVerdict.FALSE_ALARM
    return ReviewVerdict.UNDETERMINED


def _count_levels(
    published_reviews: Sequence[tuple[PublishedCandidate, CandidateReview]],
    level_of: Callable[[PublishedCandidate], RiskLevel],
) -> list[contract.ReviewLevelCount]:
    verdicts_by_level: dict[RiskLevel, list[ReviewVerdict]] = defaultdict(list)
    for candidate, review in published_reviews:
        verdicts_by_level[level_of(candidate)].append(review.verdict)
    return [
        contract.ReviewLevelCount(risk_level=level, verdicts=_count_verdicts(verdicts_by_level[level]))
        for level in _LEVELS_HIGHEST_FIRST
        if level in verdicts_by_level
    ]
