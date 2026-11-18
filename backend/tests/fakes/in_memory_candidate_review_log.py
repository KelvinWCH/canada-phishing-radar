from collections.abc import Sequence
from typing import override

from phishing_radar.candidates.interfaces.candidate_review_log import CandidateReviewLog
from phishing_radar.candidates.models.candidate_review import CandidateReview


class InMemoryCandidateReviewLog(CandidateReviewLog):
    """Returns the reviews it was given, in order."""

    def __init__(self, reviews: Sequence[CandidateReview] = ()) -> None:
        self._reviews = list(reviews)

    @override
    def find_all(self) -> list[CandidateReview]:
        return list(self._reviews)
