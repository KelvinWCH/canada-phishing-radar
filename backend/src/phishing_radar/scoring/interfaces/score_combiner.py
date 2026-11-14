from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence

from phishing_radar.campaigns.models.campaign import SharedSignal
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.scoring.models.combined_score import AssessedCandidate, CombinedScore, ScoreSignalKind
from phishing_radar.scoring.models.risk_score import RiskThresholds


class ScoreCombiner(ABC):
    """Combines candidates' name scores with the facts their evidence and assessments show."""

    @property
    @abstractmethod
    def thresholds(self) -> RiskThresholds: ...

    @property
    @abstractmethod
    def push_by_kind(self) -> Mapping[ScoreSignalKind, float]: ...

    @abstractmethod
    def combine(
        self, assessed_candidates: Sequence[AssessedCandidate], shared_signals: Iterable[SharedSignal]
    ) -> dict[CandidateId, CombinedScore]: ...
