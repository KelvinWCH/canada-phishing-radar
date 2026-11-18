from abc import ABC, abstractmethod

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence


class PageScanSearch(ABC):
    """Finds the latest existing public scan of a domain name."""

    @abstractmethod
    def find_page_scan(self, candidate_id: CandidateId, domain_name: DomainName) -> Evidence | None: ...
