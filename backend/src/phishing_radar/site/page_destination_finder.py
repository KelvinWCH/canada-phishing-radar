from collections.abc import Iterable, Sequence
from typing import Final

from phishing_radar.brands.models.brand import Brand
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import PageRecord
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.evidence.models.redirect_step import RedirectStep
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import bracket_dots
from phishing_radar.site.defanged_text import defang_domain_name

SITE_KIND_ORDER: Final = (
    PageDestinationKind.BRAND_SITE,
    PageDestinationKind.OTHER_SITE,
    PageDestinationKind.OWN_SITE,
)


class PageDestinationFinder:
    """Compares the hosts a page reached with the candidate's own site and its brand's official names."""

    def __init__(self, registrable_name_finder: RegistrableDomainNameFinder) -> None:
        self._registrable_name_finder = registrable_name_finder

    def find(
        self, domain_name: DomainName, brand: Brand, page: PageRecord
    ) -> contract.PageDestinationFacts | None:
        final_url = page.final_url
        if final_url is None:
            return None
        final_domain_name = final_url.domain_name
        if final_domain_name is None:
            return contract.PageDestinationFacts(
                kind=PageDestinationKind.OTHER_SITE, display_host=bracket_dots(str(final_url.host))
            )
        return contract.PageDestinationFacts(
            kind=self._find_kind(domain_name, brand, final_domain_name),
            display_host=defang_domain_name(final_domain_name),
        )

    def find_sites(
        self, domain_name: DomainName, brand: Brand, site_domain_names: Iterable[DomainName]
    ) -> list[contract.PageSiteFacts]:
        kinds_and_names = sorted(
            (
                (self._find_kind(domain_name, brand, site_domain_name), site_domain_name)
                for site_domain_name in site_domain_names
            ),
            key=lambda kind_and_name: (SITE_KIND_ORDER.index(kind_and_name[0]), kind_and_name[1].value),
        )
        return [
            contract.PageSiteFacts(kind=kind, display_host=defang_domain_name(site_domain_name))
            for kind, site_domain_name in kinds_and_names
        ]

    def find_redirects(
        self, domain_name: DomainName, brand: Brand, steps: Sequence[RedirectStep] | None
    ) -> list[contract.RedirectStepFacts] | None:
        if steps is None:
            return None
        return [
            contract.RedirectStepFacts(
                kind=self._find_kind(domain_name, brand, step.domain_name),
                display_host=defang_domain_name(step.domain_name),
                method=step.method,
                http_status=step.http_status,
            )
            for step in steps
        ]

    def _find_kind(
        self, domain_name: DomainName, brand: Brand, final_domain_name: DomainName
    ) -> PageDestinationKind:
        registrable = self._registrable_name_finder.find_registrable_domain_name(domain_name)
        final_registrable = self._registrable_name_finder.find_registrable_domain_name(final_domain_name)
        if final_domain_name == domain_name or (registrable is not None and registrable == final_registrable):
            return PageDestinationKind.OWN_SITE
        if brand.owns(final_domain_name):
            return PageDestinationKind.BRAND_SITE
        return PageDestinationKind.OTHER_SITE
