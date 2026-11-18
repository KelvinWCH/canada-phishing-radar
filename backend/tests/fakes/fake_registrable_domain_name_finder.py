from typing import Final, override

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder

_REGISTRABLE_LABEL_COUNT: Final = 2


class FakeRegistrableDomainNameFinder(RegistrableDomainNameFinder):
    """Keeps the last two labels; a single label is a public suffix and has no registrable part."""

    @override
    def find_registrable_domain_name(self, domain_name: DomainName) -> DomainName | None:
        labels = str(domain_name).split(".")
        if len(labels) < _REGISTRABLE_LABEL_COUNT:
            return None
        return DomainName.parse(".".join(labels[-_REGISTRABLE_LABEL_COUNT:]))
