from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError

MAX_DETAIL_LENGTH: Final = 600


class AssessmentOutcome(StrEnum):
    """What the assessment rules make of a candidate, in the order the site lists them."""

    PHISHING_SIGNS = "phishing_signs"
    PROBABLY_LEGITIMATE = "probably_legitimate"
    UNCLEAR = "unclear"


class AssessmentReasonKind(StrEnum):
    """One kind of fact behind an assessment: phishing signs first, then legitimacy signs, then notes."""

    REPORTED_BY_FEED = "reported_by_feed"
    NAMED_IN_REGULATOR_WARNING = "named_in_regulator_warning"
    NEWLY_REGISTERED = "newly_registered"
    EMBEDS_OFFICIAL_DOMAIN_NAME = "embeds_official_domain_name"
    BRAND_NAMED_FREE_SITE = "brand_named_free_site"
    BRAND_SIGN_IN_PAGE = "brand_sign_in_page"
    FORM_POSTS_ELSEWHERE = "form_posts_elsewhere"
    PHISHING_WARNING_PAGE = "phishing_warning_page"
    BRAND_ONLY_IN_SUBDOMAIN = "brand_only_in_subdomain"
    HOST_ON_PARKED_SITE = "host_on_parked_site"
    NOT_REGISTERED = "not_registered"
    BRAND_PROTECTION_REGISTRAR = "brand_protection_registrar"
    LONG_REGISTERED = "long_registered"
    SENDS_TO_BRAND_SITE = "sends_to_brand_site"
    PAGE_NAMES_ITS_SITE = "page_names_its_site"
    LURE_WORD_BESIDE_BRAND = "lure_word_beside_brand"
    REGISTRATION_UNKNOWN = "registration_unknown"
    NOT_CAPTURED = "not_captured"

    @property
    def points_to(self) -> AssessmentOutcome:
        return _OUTCOME_BY_KIND[self]


_OUTCOME_BY_KIND: Final[dict[AssessmentReasonKind, AssessmentOutcome]] = {
    AssessmentReasonKind.REPORTED_BY_FEED: AssessmentOutcome.PHISHING_SIGNS,
    AssessmentReasonKind.NAMED_IN_REGULATOR_WARNING: AssessmentOutcome.PHISHING_SIGNS,
    AssessmentReasonKind.NEWLY_REGISTERED: AssessmentOutcome.PHISHING_SIGNS,
    AssessmentReasonKind.EMBEDS_OFFICIAL_DOMAIN_NAME: AssessmentOutcome.PHISHING_SIGNS,
    AssessmentReasonKind.BRAND_NAMED_FREE_SITE: AssessmentOutcome.PHISHING_SIGNS,
    AssessmentReasonKind.BRAND_SIGN_IN_PAGE: AssessmentOutcome.PHISHING_SIGNS,
    AssessmentReasonKind.FORM_POSTS_ELSEWHERE: AssessmentOutcome.PHISHING_SIGNS,
    AssessmentReasonKind.PHISHING_WARNING_PAGE: AssessmentOutcome.PHISHING_SIGNS,
    AssessmentReasonKind.BRAND_ONLY_IN_SUBDOMAIN: AssessmentOutcome.PROBABLY_LEGITIMATE,
    AssessmentReasonKind.HOST_ON_PARKED_SITE: AssessmentOutcome.PROBABLY_LEGITIMATE,
    AssessmentReasonKind.NOT_REGISTERED: AssessmentOutcome.PROBABLY_LEGITIMATE,
    AssessmentReasonKind.BRAND_PROTECTION_REGISTRAR: AssessmentOutcome.PROBABLY_LEGITIMATE,
    AssessmentReasonKind.LONG_REGISTERED: AssessmentOutcome.PROBABLY_LEGITIMATE,
    AssessmentReasonKind.SENDS_TO_BRAND_SITE: AssessmentOutcome.PROBABLY_LEGITIMATE,
    AssessmentReasonKind.PAGE_NAMES_ITS_SITE: AssessmentOutcome.PROBABLY_LEGITIMATE,
    AssessmentReasonKind.LURE_WORD_BESIDE_BRAND: AssessmentOutcome.UNCLEAR,
    AssessmentReasonKind.REGISTRATION_UNKNOWN: AssessmentOutcome.UNCLEAR,
    AssessmentReasonKind.NOT_CAPTURED: AssessmentOutcome.UNCLEAR,
}
_OUTCOME_ORDER: Final = tuple(AssessmentOutcome)


@dataclass(frozen=True, slots=True, kw_only=True)
class AssessmentReason:
    """One fact behind an assessment, with a one-sentence ``detail`` for people."""

    kind: AssessmentReasonKind
    detail: str

    def __post_init__(self) -> None:
        if not self.detail.strip() or len(self.detail) > MAX_DETAIL_LENGTH:
            raise InvalidValueError(f"a reason's detail must be 1 to {MAX_DETAIL_LENGTH} characters")

    @property
    def points_to(self) -> AssessmentOutcome:
        return self.kind.points_to


@dataclass(frozen=True, slots=True, kw_only=True)
class Assessment:
    """A candidate's outcome and the reasons behind it."""

    outcome: AssessmentOutcome
    reasons: tuple[AssessmentReason, ...]

    def __post_init__(self) -> None:
        kinds = [reason.kind for reason in self.reasons]
        if len(set(kinds)) != len(kinds):
            raise InvalidValueError("an assessment lists each kind of reason at most once")
        positions = [_OUTCOME_ORDER.index(reason.points_to) for reason in self.reasons]
        if positions != sorted(positions):
            raise InvalidValueError("reasons must list phishing signs, then legitimacy signs, then notes")
        _check_outcome(self.outcome, {reason.points_to for reason in self.reasons})

    def has_reason(self, kind: AssessmentReasonKind) -> bool:
        return any(reason.kind is kind for reason in self.reasons)


def _check_outcome(outcome: AssessmentOutcome, pointed_to: set[AssessmentOutcome]) -> None:
    has_phishing_sign = AssessmentOutcome.PHISHING_SIGNS in pointed_to
    if has_phishing_sign != (outcome is AssessmentOutcome.PHISHING_SIGNS):
        raise InvalidValueError(
            "the outcome is phishing_signs exactly when a reason points to phishing signs"
        )
    if outcome is AssessmentOutcome.PROBABLY_LEGITIMATE and outcome not in pointed_to:
        raise InvalidValueError("a probably legitimate outcome needs a legitimacy sign among its reasons")
