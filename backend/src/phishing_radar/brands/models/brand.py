import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, NewType

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

BrandId = NewType("BrandId", str)

MIN_KEYWORD_LENGTH: Final = 5
MIN_SHORT_TOKEN_LENGTH: Final = 2
MAX_SHORT_TOKEN_LENGTH: Final = 15
_BRAND_ID_PATTERN: Final = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
_WORD_PATTERN: Final = re.compile(r"[a-z0-9]+")


class BrandCategory(StrEnum):
    """What kind of organization a brand is."""

    BANK = "bank"
    INVESTING = "investing"
    PAYMENTS = "payments"
    FINTECH = "fintech"
    CREDIT_UNION = "credit_union"
    GOVERNMENT = "government"


@dataclass(frozen=True, slots=True, kw_only=True)
class Brand:
    """An organization whose customers phishing sites try to fool."""

    id: BrandId
    display_name: str
    category: BrandCategory
    official_domain_names: frozenset[DomainName]
    keywords: frozenset[str]
    short_tokens: frozenset[str] = frozenset()
    product_words: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not _BRAND_ID_PATTERN.fullmatch(self.id):
            raise InvalidValueError(f"brand id must be lowercase words joined by hyphens: {self.id!r}")
        if not self.display_name.strip():
            raise InvalidValueError(f"brand {self.id!r} needs a display name")
        if not self.official_domain_names:
            raise InvalidValueError(f"brand {self.id!r} needs at least one official domain name")
        if not self.keywords and not self.short_tokens:
            raise InvalidValueError(f"brand {self.id!r} needs at least one keyword or short token")
        for keyword in self.keywords:
            if not _WORD_PATTERN.fullmatch(keyword) or len(keyword) < MIN_KEYWORD_LENGTH:
                raise InvalidValueError(
                    f"brand {self.id!r} keyword must be 5+ lowercase letters: {keyword!r}"
                )
        for token in self.short_tokens:
            if not _WORD_PATTERN.fullmatch(token) or not (
                MIN_SHORT_TOKEN_LENGTH <= len(token) <= MAX_SHORT_TOKEN_LENGTH
            ):
                raise InvalidValueError(
                    f"brand {self.id!r} short token must be 2-15 lowercase letters: {token!r}"
                )
        if not self.product_words <= self.keywords:
            raise InvalidValueError(f"brand {self.id!r} product words must be among its keywords")

    def owns(self, domain_name: DomainName) -> bool:
        return any(domain_name.is_within(official) for official in self.official_domain_names)
