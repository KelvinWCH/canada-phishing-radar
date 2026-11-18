from typing import Final

from phishing_radar.brands.models.brand import Brand, BrandCategory, BrandId
from phishing_radar.common.models.domain_name import DomainName

FICTIONAL_PUBLIC_SUFFIX_LIST_TEXT: Final = """\
// A tiny list in the public_suffix_list.dat format, with every kind of rule.
// ===BEGIN ICANN DOMAINS===
test
co.test
example
*.wild.test
!www.wild.test
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
freehost.test
pages.example
// ===END PRIVATE DOMAINS===
"""


def build_brand(
    display_name: str,
    *,
    official: tuple[str, ...],
    keywords: tuple[str, ...],
    short_tokens: tuple[str, ...] = (),
    category: BrandCategory = BrandCategory.BANK,
) -> Brand:
    """A brand whose id is its display name in lowercase, with hyphens for spaces."""
    return Brand(
        id=BrandId(display_name.lower().replace(" ", "-")),
        display_name=display_name,
        category=category,
        official_domain_names=frozenset(DomainName.parse(text) for text in official),
        keywords=frozenset(keywords),
        short_tokens=frozenset(short_tokens),
    )


EXAMPLE_BANK: Final = build_brand(
    "Example Bank",
    official=("examplebank.test", "exb.test"),
    keywords=("examplebank", "exampleonline"),
    short_tokens=("exb",),
)
MAPLE_TRUST: Final = build_brand(
    "Maple Trust",
    official=("mapletrust.test",),
    keywords=("mapletrust",),
    short_tokens=("maple",),
)
TEAL_DOMINION: Final = build_brand(
    "Teal Dominion",
    official=("tealdominion.test", "td.test"),
    keywords=("tealdominion",),
    short_tokens=("td",),
)
EQUAL_QUARTER: Final = build_brand(
    "Equal Quarter",
    official=("equalquarter.test",),
    keywords=("equalquarterbank",),
    short_tokens=("eq",),
)
NEO_EXAMPLE: Final = build_brand(
    "Neo Example",
    official=("neoexample.test",),
    keywords=("neoexample",),
    short_tokens=("neo",),
    category=BrandCategory.FINTECH,
)
TRANSAC: Final = build_brand(
    "Transac",
    official=("transac.test",),
    keywords=("transacpay",),
    short_tokens=("transac",),
    category=BrandCategory.PAYMENTS,
)
ACME_FINANCIAL: Final = build_brand(
    "Acme Financial",
    official=("acmefinancial.test",),
    keywords=("acmefinancial",),
    short_tokens=("acme",),
    category=BrandCategory.FINTECH,
)
AC_FINANCIAL: Final = build_brand("AC Financial", official=("acfinancial.test",), keywords=("acfinancial",))

FICTIONAL_BRANDS: Final[tuple[Brand, ...]] = (
    EXAMPLE_BANK,
    MAPLE_TRUST,
    TEAL_DOMINION,
    EQUAL_QUARTER,
    NEO_EXAMPLE,
    TRANSAC,
    ACME_FINANCIAL,
    AC_FINANCIAL,
)
