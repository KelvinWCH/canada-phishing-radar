from abc import ABC, abstractmethod

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch


class LookalikeDetector(ABC):
    """Finds the brand a domain name most likely imitates, if any."""

    @abstractmethod
    def detect(self, domain_name: DomainName) -> LookalikeMatch | None: ...

    @abstractmethod
    def detect_certificate_name(self, domain_name: DomainName) -> LookalikeMatch | None: ...

    @abstractmethod
    def detect_feed_target(self, domain_name: DomainName, target_text: str) -> LookalikeMatch | None: ...
