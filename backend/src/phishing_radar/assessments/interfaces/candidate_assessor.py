from abc import ABC, abstractmethod

from phishing_radar.assessments.models.assessment import Assessment
from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.evidence.models.evidence import Evidence


class CandidateAssessor(ABC):
    """Takes a second look at a candidate with facts beyond its name."""

    @abstractmethod
    def assess(
        self,
        candidate: Candidate,
        brand: Brand,
        evidence: Evidence | None,
        *,
        is_named_in_regulator_warning: bool,
    ) -> Assessment: ...
