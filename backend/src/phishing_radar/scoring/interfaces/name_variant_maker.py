from abc import ABC, abstractmethod

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.scoring.models.name_variant import NameVariant


class NameVariantMaker(ABC):
    """Edits a candidate's name in the ways ``NameEditKind`` lists."""

    @abstractmethod
    def make_variants(self, domain_name: DomainName) -> list[NameVariant]: ...
