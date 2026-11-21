import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, NewType

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.errors import InvalidValueError

CampaignId = NewType("CampaignId", str)

MIN_CAMPAIGN_SIZE: Final = 2
MAX_SIGNAL_VALUE_LENGTH: Final = 300
SIGNAL_DIGEST_LENGTH: Final = 12


class SignalKind(StrEnum):
    """What two or more candidates have in common."""

    CERTIFICATE = "certificate"
    IP = "ip"
    ASN_DAY = "asn_day"
    PAGE_TITLE = "page_title"
    PAGE_HASH = "page_hash"
    REGISTRAR_PATTERN = "registrar_pattern"


@dataclass(frozen=True, slots=True, kw_only=True)
class SharedSignal:
    """One value shared by several candidates, such as the same hosting IP address."""

    kind: SignalKind
    value: str
    candidate_ids: frozenset[CandidateId]

    def __post_init__(self) -> None:
        if not self.value or len(self.value) > MAX_SIGNAL_VALUE_LENGTH:
            raise InvalidValueError(f"signal value must be 1 to {MAX_SIGNAL_VALUE_LENGTH} characters")
        if len(self.candidate_ids) < MIN_CAMPAIGN_SIZE:
            raise InvalidValueError("a shared signal links at least two candidates")

    @property
    def node_id(self) -> str:
        digest = hashlib.sha256(self.value.encode("utf-8")).hexdigest()[:SIGNAL_DIGEST_LENGTH]
        return f"signal:{self.kind}:{digest}"


@dataclass(frozen=True, slots=True, kw_only=True)
class Campaign:
    """A group of at least two candidates connected by shared signals."""

    campaign_id: CampaignId
    candidate_ids: frozenset[CandidateId]
    shared_signals: tuple[SharedSignal, ...]

    def __post_init__(self) -> None:
        if not self.campaign_id.strip():
            raise InvalidValueError("campaign id must not be empty")
        if len(self.candidate_ids) < MIN_CAMPAIGN_SIZE:
            raise InvalidValueError("a campaign has at least two candidates")
        if not self.shared_signals:
            raise InvalidValueError("a campaign needs at least one shared signal")
        for signal in self.shared_signals:
            if not signal.candidate_ids <= self.candidate_ids:
                raise InvalidValueError("a campaign's signals may only link its own candidates")
