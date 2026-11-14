from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from typing import Final

from phishing_radar.candidates.models.candidate import CandidateId, candidate_id_for
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

MAX_NOTE_LENGTH: Final = 300
MAX_REVIEWER_LENGTH: Final = 60


class ReviewVerdict(StrEnum):
    """What a reviewer made of a candidate."""

    REAL_LOOKALIKE = "real_lookalike"
    FALSE_ALARM = "false_alarm"
    UNDETERMINED = "undetermined"


class ReviewFinding(StrEnum):
    """What kind of real lookalike or false alarm a reviewer found."""

    IMPERSONATION = "impersonation"
    SQUAT = "squat"
    UNRELATED_OWNER = "unrelated_owner"
    BRAND_OWN = "brand_own"
    CATCH_ALL = "catch_all"
    SUPPLIER = "supplier"
    OTHER_ABUSE = "other_abuse"

    @property
    def verdict(self) -> "ReviewVerdict":
        if self in {ReviewFinding.IMPERSONATION, ReviewFinding.SQUAT}:
            return ReviewVerdict.REAL_LOOKALIKE
        return ReviewVerdict.FALSE_ALARM


@dataclass(frozen=True, slots=True, kw_only=True)
class CandidateReview:
    """One reviewer's verdict on one candidate, with a one-sentence ``note`` saying what decided it."""

    domain_name: DomainName
    verdict: ReviewVerdict
    note: str
    reviewer: str
    reviewed_on: date
    finding: ReviewFinding | None = None

    def __post_init__(self) -> None:
        if not self.note.strip() or len(self.note) > MAX_NOTE_LENGTH:
            raise InvalidValueError(f"a review's note must be 1 to {MAX_NOTE_LENGTH} characters")
        if not self.reviewer.strip() or len(self.reviewer) > MAX_REVIEWER_LENGTH:
            raise InvalidValueError(f"a review's reviewer must be 1 to {MAX_REVIEWER_LENGTH} characters")
        if self.finding is not None and self.finding.verdict is not self.verdict:
            raise InvalidValueError(
                f"a {self.finding.value} finding can't go with a {self.verdict.value} verdict"
            )

    @property
    def candidate_id(self) -> CandidateId:
        return candidate_id_for(self.domain_name)
