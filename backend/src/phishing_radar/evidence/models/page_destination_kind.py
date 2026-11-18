from enum import StrEnum


class PageDestinationKind(StrEnum):
    """Where a captured page ended up, compared with the candidate's own name and its brand's names."""

    OWN_SITE = "own_site"
    BRAND_SITE = "brand_site"
    OTHER_SITE = "other_site"
