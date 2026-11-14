from abc import ABC, abstractmethod
from collections.abc import Sequence

from phishing_radar.candidates.models.candidate import Candidate, CandidateId


class CandidateStore(ABC):
    """Keeps one merged candidate per domain name."""

    @abstractmethod
    def save(self, candidates: Sequence[Candidate]) -> None: ...

    @abstractmethod
    def find_all(self) -> list[Candidate]: ...

    @abstractmethod
    def find_by_id(self, candidate_id: CandidateId) -> Candidate | None: ...
