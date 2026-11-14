from abc import ABC, abstractmethod

from phishing_radar.candidates.models.candidate_review import CandidateReview


class CandidateReviewLog(ABC):
    """Lists the reviews recorded so far, at most one for each domain name."""

    @abstractmethod
    def find_all(self) -> list[CandidateReview]: ...
