from collections.abc import Mapping, Sequence
from typing import override

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.scoring.interfaces.name_variant_maker import NameVariantMaker
from phishing_radar.scoring.models.name_variant import NameVariant


class FakeNameVariantMaker(NameVariantMaker):
    """Gives each name the variants in ``variants_by_domain_name``, and none to other names."""

    def __init__(self, variants_by_domain_name: Mapping[DomainName, Sequence[NameVariant]]) -> None:
        self._variants_by_domain_name = {
            name: list(variants) for name, variants in variants_by_domain_name.items()
        }

    @override
    def make_variants(self, domain_name: DomainName) -> list[NameVariant]:
        return list(self._variants_by_domain_name.get(domain_name, ()))
