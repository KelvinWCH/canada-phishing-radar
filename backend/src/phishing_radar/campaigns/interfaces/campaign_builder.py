from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence

from phishing_radar.campaigns.models.campaign import Campaign
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.evidence.models.evidence import Evidence


class CampaignBuilder(ABC):
    """Links candidates that share hosting, certificates, page fingerprints or registration details."""

    @abstractmethod
    def build_campaigns(
        self,
        candidates: Sequence[Candidate],
        evidence_by_candidate_id: Mapping[CandidateId, Evidence],
        certificates: Sequence[Certificate],
    ) -> list[Campaign]: ...
