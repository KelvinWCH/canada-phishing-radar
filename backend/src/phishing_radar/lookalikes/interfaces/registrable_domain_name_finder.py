from abc import ABC, abstractmethod

from phishing_radar.common.models.domain_name import DomainName


class RegistrableDomainNameFinder(ABC):
    """Splits a domain name at its public suffix."""

    @abstractmethod
    def find_registrable_domain_name(self, domain_name: DomainName) -> DomainName | None: ...
