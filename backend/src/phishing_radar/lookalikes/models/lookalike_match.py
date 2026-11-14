from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_ratio

MAX_MATCHED_TEXT_LENGTH: Final = 253


class MatchKind(StrEnum):
    """The way a domain name imitates a brand."""

    TYPO = "typo"
    HOMOGLYPH = "homoglyph"
    COMBO = "combo"
    BRAND_IN_SUBDOMAIN = "brand_in_subdomain"
    TLD_SWAP = "tld_swap"
    INSERTION = "insertion"
    FEED_TARGET = "feed_target"


@dataclass(frozen=True, slots=True, kw_only=True)
class LookalikeMatch:
    """A domain name that looks like one brand, how it does, and how closely."""

    domain_name: DomainName
    brand_id: BrandId
    match_kind: MatchKind
    matched_text: str
    similarity_ratio: float

    def __post_init__(self) -> None:
        if not self.matched_text or len(self.matched_text) > MAX_MATCHED_TEXT_LENGTH:
            raise InvalidValueError("matched text must be 1 to 253 characters")
        require_ratio(self.similarity_ratio, field_name="similarity_ratio")
