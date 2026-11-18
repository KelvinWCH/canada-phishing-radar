from enum import StrEnum
from typing import Final


class SiteBuilderKind(StrEnum):
    """What sort of maker a site builder is."""

    APP_BUILDER = "app_builder"
    SITE_BUILDER = "site_builder"
    STARTER_TEMPLATE = "starter_template"


class SiteBuilder(StrEnum):
    """A service or starter project whose marks a captured page carries."""

    LOVABLE = "lovable"
    V0 = "v0"
    BOLT = "bolt"
    BASE44 = "base44"
    REPLIT = "replit"
    GUMLOOP = "gumloop"
    WIX = "wix"
    SQUARESPACE = "squarespace"
    WORDPRESS = "wordpress"
    WEBFLOW = "webflow"
    FRAMER = "framer"
    SHOPIFY = "shopify"
    TILDA = "tilda"
    GODADDY = "godaddy"
    NEXT_STARTER = "next_starter"
    VITE_STARTER = "vite_starter"
    REACT_STARTER = "react_starter"

    @property
    def kind(self) -> SiteBuilderKind:
        return _KIND_BY_BUILDER[self]


class SiteBuilderClue(StrEnum):
    """What showed that a page was made with a site builder, from the most telling to the least."""

    PAGE_CODE = "page_code"
    LOADED_FILES = "loaded_files"
    ADDRESS = "address"
    TITLE = "title"


_KIND_BY_BUILDER: Final[dict[SiteBuilder, SiteBuilderKind]] = {
    SiteBuilder.LOVABLE: SiteBuilderKind.APP_BUILDER,
    SiteBuilder.V0: SiteBuilderKind.APP_BUILDER,
    SiteBuilder.BOLT: SiteBuilderKind.APP_BUILDER,
    SiteBuilder.BASE44: SiteBuilderKind.APP_BUILDER,
    SiteBuilder.REPLIT: SiteBuilderKind.APP_BUILDER,
    SiteBuilder.GUMLOOP: SiteBuilderKind.APP_BUILDER,
    SiteBuilder.WIX: SiteBuilderKind.SITE_BUILDER,
    SiteBuilder.SQUARESPACE: SiteBuilderKind.SITE_BUILDER,
    SiteBuilder.WORDPRESS: SiteBuilderKind.SITE_BUILDER,
    SiteBuilder.WEBFLOW: SiteBuilderKind.SITE_BUILDER,
    SiteBuilder.FRAMER: SiteBuilderKind.SITE_BUILDER,
    SiteBuilder.SHOPIFY: SiteBuilderKind.SITE_BUILDER,
    SiteBuilder.TILDA: SiteBuilderKind.SITE_BUILDER,
    SiteBuilder.GODADDY: SiteBuilderKind.SITE_BUILDER,
    SiteBuilder.NEXT_STARTER: SiteBuilderKind.STARTER_TEMPLATE,
    SiteBuilder.VITE_STARTER: SiteBuilderKind.STARTER_TEMPLATE,
    SiteBuilder.REACT_STARTER: SiteBuilderKind.STARTER_TEMPLATE,
}
