import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Final, NewType

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch

CandidateId = NewType("CandidateId", str)

CANDIDATE_ID_LENGTH: Final = 12
_CANDIDATE_ID_PATTERN: Final = re.compile(r"[0-9a-f]{12}")


def candidate_id_for(domain_name: DomainName) -> CandidateId:
    """The stable id of the candidate for ``domain_name``."""
    digest = hashlib.sha256(domain_name.value.encode("ascii")).hexdigest()
    return CandidateId(digest[:CANDIDATE_ID_LENGTH])


def parse_candidate_id(raw: str) -> CandidateId:
    """Validate text as a candidate id."""
    if not _CANDIDATE_ID_PATTERN.fullmatch(raw):
        raise InvalidValueError(f"candidate id must be 12 lowercase hex characters: {raw!r}")
    return CandidateId(raw)


@dataclass(frozen=True, slots=True, kw_only=True)
class Candidate:
    """A domain name that may imitate a brand, with its best lookalike match and when we saw it."""

    domain_name: DomainName
    lookalike_match: LookalikeMatch
    first_seen_at: datetime
    last_seen_at: datetime
    sources: frozenset[SightingSource]
    sighting_count: int

    def __post_init__(self) -> None:
        if self.lookalike_match.domain_name != self.domain_name:
            raise InvalidValueError("a candidate's match must be for the candidate's own domain name")
        require_utc(self.first_seen_at, field_name="first_seen_at")
        require_utc(self.last_seen_at, field_name="last_seen_at")
        if self.last_seen_at < self.first_seen_at:
            raise InvalidValueError("last_seen_at is earlier than first_seen_at")
        if not self.sources:
            raise InvalidValueError("a candidate needs at least one source")
        if self.sighting_count < 1:
            raise InvalidValueError("a candidate needs at least one sighting")

    @property
    def candidate_id(self) -> CandidateId:
        return candidate_id_for(self.domain_name)
