from dataclasses import dataclass
from enum import StrEnum

from phishing_radar.common.models.domain_name import DomainName


class NameEditKind(StrEnum):
    """One way of editing a name."""

    REGISTRABLE_DOMAIN_NAME = "registrable_domain_name"
    WITHOUT_PHISHING_WORDS = "without_phishing_words"
    WITHOUT_DIGITS_AND_HYPHENS = "without_digits_and_hyphens"
    DOT_COM = "dot_com"
    WITHOUT_BRAND_WORD = "without_brand_word"


@dataclass(frozen=True, slots=True, kw_only=True)
class NameVariant:
    """One edit of a candidate's name: what was done and the name it gives."""

    edit_kind: NameEditKind
    domain_name: DomainName
