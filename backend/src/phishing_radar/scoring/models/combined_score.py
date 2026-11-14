import math
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from phishing_radar.assessments.models.assessment import Assessment
from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_ratio
from phishing_radar.evidence.models.evidence import Evidence

NAME_LOG_ODDS_LIMIT: Final = 2.0
MAX_DETAIL_LENGTH: Final = 600
MAX_PUSH: Final = 10.0


class ScoreSignalKind(StrEnum):
    """A fact beyond the name that moves the combined score: raising signals first, then lowering ones."""

    REPORTED_BY_FEED = "reported_by_feed"
    NAMED_IN_REGULATOR_WARNING = "named_in_regulator_warning"
    PHISHING_WARNING_PAGE = "phishing_warning_page"
    REGISTERED_WITHIN_A_WEEK = "registered_within_a_week"
    REGISTERED_WITHIN_90_DAYS = "registered_within_90_days"
    SHARES_WITH_REPORTED_NAME = "shares_with_reported_name"
    SHARES_WITH_NEW_NAME = "shares_with_new_name"
    LOOKS_LIKE_THE_BRAND = "looks_like_the_brand"
    LONG_REGISTERED = "long_registered"
    OLD_SWAP_OR_SUBDOMAIN = "old_swap_or_subdomain"
    PRODUCT_WORD_WITHOUT_BRAND = "product_word_without_brand"
    LEADS_TO_BRAND_SITE_AND_OLD = "leads_to_brand_site_and_old"
    HOST_ON_PARKED_SITE = "host_on_parked_site"
    NOT_REGISTERED = "not_registered"
    BRAND_PROTECTION_REGISTRAR = "brand_protection_registrar"
    SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME = "shares_certificate_with_brand_held_name"


_KIND_ORDER: Final = {kind: index for index, kind in enumerate(ScoreSignalKind)}


@dataclass(frozen=True, slots=True, kw_only=True)
class ScoreSignal:
    """One fact's push on the combined score, in log-odds, with a one-sentence ``detail`` for people."""

    kind: ScoreSignalKind
    push: float
    detail: str

    def __post_init__(self) -> None:
        if not math.isfinite(self.push) or self.push == 0 or abs(self.push) > MAX_PUSH:
            raise InvalidValueError(f"a signal's push must be nonzero and at most {MAX_PUSH} either way")
        if not self.detail.strip() or len(self.detail) > MAX_DETAIL_LENGTH:
            raise InvalidValueError(f"a signal's detail must be 1 to {MAX_DETAIL_LENGTH} characters")


@dataclass(frozen=True, slots=True, kw_only=True)
class CombinedScore:
    """A candidate's combined score: its name score, then each signal's push, to ``value``."""

    name_score: float
    signals: tuple[ScoreSignal, ...]

    def __post_init__(self) -> None:
        require_ratio(self.name_score, field_name="name_score")
        kinds = [signal.kind for signal in self.signals]
        if len(set(kinds)) != len(kinds):
            raise InvalidValueError("a combined score lists each kind of signal at most once")
        if kinds != sorted(kinds, key=_KIND_ORDER.__getitem__):
            raise InvalidValueError("a combined score lists its signals in the kinds' order")

    @property
    def start(self) -> float:
        return hold_log_odds(self.name_score)

    @property
    def value(self) -> float:
        return _logistic(self.start + sum(signal.push for signal in self.signals))

    def has_signal(self, kind: ScoreSignalKind) -> bool:
        return any(signal.kind is kind for signal in self.signals)


@dataclass(frozen=True, slots=True, kw_only=True)
class AssessedCandidate:
    """What the combined score reads about one candidate."""

    candidate: Candidate
    brand: Brand
    name_score: float
    assessment: Assessment
    evidence: Evidence | None

    def __post_init__(self) -> None:
        require_ratio(self.name_score, field_name="name_score")
        if self.candidate.lookalike_match.brand_id != self.brand.id:
            raise InvalidValueError("an assessed candidate's brand is the one its lookalike match names")

    @property
    def candidate_id(self) -> CandidateId:
        return self.candidate.candidate_id


def hold_log_odds(score: float) -> float:
    """A score's log-odds, held within ``NAME_LOG_ODDS_LIMIT`` either way (0 and 1 included)."""
    require_ratio(score, field_name="score")
    limit_score = _logistic(NAME_LOG_ODDS_LIMIT)
    held = min(max(score, 1 - limit_score), limit_score)
    return math.log(held / (1 - held))


def _logistic(log_odds: float) -> float:
    if log_odds >= 0:
        return 1 / (1 + math.exp(-log_odds))
    exponential = math.exp(log_odds)
    return exponential / (1 + exponential)
