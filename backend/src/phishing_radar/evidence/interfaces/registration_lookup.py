from abc import ABC, abstractmethod

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import RegistrationRecord


class RegistrationLookup(ABC):
    """Finds registration facts for a registrable domain name, such as through RDAP."""

    @abstractmethod
    def find_registration(self, domain_name: DomainName) -> RegistrationRecord | None: ...
