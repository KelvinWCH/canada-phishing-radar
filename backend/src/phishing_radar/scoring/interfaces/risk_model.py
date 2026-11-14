from abc import ABC, abstractmethod
from collections.abc import Sequence

from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.scoring.models.risk_score import RiskScore
from phishing_radar.scoring.models.score_breakdown import ScoreBreakdown


class RiskModel(ABC):
    """A trained model that turns a candidate and its evidence into a 0-1 risk score."""

    @property
    @abstractmethod
    def model_version(self) -> str: ...

    @abstractmethod
    def score(self, candidates: Sequence[Candidate], evidence: Sequence[Evidence]) -> list[RiskScore]: ...

    @abstractmethod
    def explain(self, domain_name: DomainName) -> ScoreBreakdown: ...

    @abstractmethod
    def score_domain_names(self, domain_names: Sequence[DomainName]) -> list[float]: ...
