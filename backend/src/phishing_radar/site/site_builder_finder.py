from collections.abc import Iterable
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.evidence.models.site_builder import SiteBuilder, SiteBuilderClue
from phishing_radar.site import contract

TITLE_BUILDERS: Final[dict[str, SiteBuilder]] = {
    "artifact | gumloop": SiteBuilder.GUMLOOP,
    "create next app": SiteBuilder.NEXT_STARTER,
    "lovable app": SiteBuilder.LOVABLE,
    "lovable generated project": SiteBuilder.LOVABLE,
    "react app": SiteBuilder.REACT_STARTER,
    "v0 app": SiteBuilder.V0,
    "vite + lit": SiteBuilder.VITE_STARTER,
    "vite + lit + ts": SiteBuilder.VITE_STARTER,
    "vite + preact": SiteBuilder.VITE_STARTER,
    "vite + preact + ts": SiteBuilder.VITE_STARTER,
    "vite + react": SiteBuilder.VITE_STARTER,
    "vite + react + ts": SiteBuilder.VITE_STARTER,
    "vite + svelte": SiteBuilder.VITE_STARTER,
    "vite + svelte + ts": SiteBuilder.VITE_STARTER,
    "vite + vue": SiteBuilder.VITE_STARTER,
    "vite + vue + ts": SiteBuilder.VITE_STARTER,
    "vite app": SiteBuilder.VITE_STARTER,
}

HOST_BUILDERS: Final[dict[DomainName, SiteBuilder]] = {
    DomainName("base44.app"): SiteBuilder.BASE44,
    DomainName("base44.com"): SiteBuilder.BASE44,
    DomainName("bolt.host"): SiteBuilder.BOLT,
    DomainName("cdn.shopify.com"): SiteBuilder.SHOPIFY,
    DomainName("framer.app"): SiteBuilder.FRAMER,
    DomainName("framer.website"): SiteBuilder.FRAMER,
    DomainName("framerusercontent.com"): SiteBuilder.FRAMER,
    DomainName("godaddysites.com"): SiteBuilder.GODADDY,
    DomainName("gpteng.co"): SiteBuilder.LOVABLE,
    DomainName("lovable.app"): SiteBuilder.LOVABLE,
    DomainName("lovableproject.com"): SiteBuilder.LOVABLE,
    DomainName("myshopify.com"): SiteBuilder.SHOPIFY,
    DomainName("parastorage.com"): SiteBuilder.WIX,
    DomainName("repl.co"): SiteBuilder.REPLIT,
    DomainName("replit.app"): SiteBuilder.REPLIT,
    DomainName("replit.dev"): SiteBuilder.REPLIT,
    DomainName("squarespace-cdn.com"): SiteBuilder.SQUARESPACE,
    DomainName("squarespace.com"): SiteBuilder.SQUARESPACE,
    DomainName("tilda.ws"): SiteBuilder.TILDA,
    DomainName("tildacdn.com"): SiteBuilder.TILDA,
    DomainName("webflow.io"): SiteBuilder.WEBFLOW,
    DomainName("website-files.com"): SiteBuilder.WEBFLOW,
    DomainName("wixsite.com"): SiteBuilder.WIX,
    DomainName("wixstatic.com"): SiteBuilder.WIX,
    DomainName("wordpress.com"): SiteBuilder.WORDPRESS,
    DomainName("wp.com"): SiteBuilder.WORDPRESS,
}


class SiteBuilderFinder:
    """Reads a captured page's clues to the builders it was made with, the most telling clue first."""

    def find(
        self, evidence: Evidence, destination: contract.PageDestinationFacts | None
    ) -> list[contract.SiteBuilderFacts]:
        page = evidence.page
        if page is None or (destination is not None and destination.kind is PageDestinationKind.BRAND_SITE):
            return []
        clue_by_builder: dict[SiteBuilder, SiteBuilderClue] = {}
        page_visit = evidence.page_visit
        if page_visit is not None and page_visit.site_builders is not None:
            self._note(clue_by_builder, page_visit.site_builders, SiteBuilderClue.PAGE_CODE)
        if evidence.page_code is not None:
            loaded_from = evidence.page_code.loaded_from_domain_names
            self._note(clue_by_builder, _find_host_builders(loaded_from), SiteBuilderClue.LOADED_FILES)
        final_domain_name = None if page.final_url is None else page.final_url.domain_name
        if final_domain_name is not None:
            self._note(clue_by_builder, _find_host_builders([final_domain_name]), SiteBuilderClue.ADDRESS)
        title_builder = (
            None if page.title is None else TITLE_BUILDERS.get(" ".join(page.title.split()).casefold())
        )
        if title_builder is not None:
            self._note(clue_by_builder, [title_builder], SiteBuilderClue.TITLE)
        found = [
            contract.SiteBuilderFacts(builder=builder, kind=builder.kind, clue=clue_by_builder[builder])
            for builder in SiteBuilder
            if builder in clue_by_builder
        ]
        return found[: contract.MAX_SITE_BUILDERS]

    @staticmethod
    def _note(
        clue_by_builder: dict[SiteBuilder, SiteBuilderClue],
        builders: Iterable[SiteBuilder],
        clue: SiteBuilderClue,
    ) -> None:
        for builder in builders:
            clue_by_builder.setdefault(builder, clue)


def _find_host_builders(domain_names: Iterable[DomainName]) -> set[SiteBuilder]:
    return {
        builder
        for domain_name in domain_names
        for host, builder in HOST_BUILDERS.items()
        if domain_name.is_within(host)
    }
