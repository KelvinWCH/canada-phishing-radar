import math
import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_ratio, require_utc

MAX_LABEL_LENGTH: Final = 60
_FEATURE_PATTERN: Final = re.compile(r"[a-z][a-z0-9_]*")


class RiskLevel(StrEnum):
    """How risky a candidate is, from score thresholds."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True, slots=True, kw_only=True)
class RiskThresholds:
    """Score cut-offs: at or above ``high`` is HIGH, at or above ``medium`` is MEDIUM, the rest LOW."""

    high: float
    medium: float

    def __post_init__(self) -> None:
        require_ratio(self.high, field_name="high")
        require_ratio(self.medium, field_name="medium")
        if self.medium > self.high:
            raise InvalidValueError("the medium threshold can't be above the high threshold")

    def level_for(self, score: float) -> RiskLevel:
        if score >= self.high:
            return RiskLevel.HIGH
        if score >= self.medium:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW


@dataclass(frozen=True, slots=True, kw_only=True)
class ScoreReason:
    """One feature's push on a score, from the model's SHAP values."""

    feature: str
    label: str
    contribution: float

    def __post_init__(self) -> None:
        if not _FEATURE_PATTERN.fullmatch(self.feature):
            raise InvalidValueError(f"feature key must be snake_case: {self.feature!r}")
        if not self.label.strip() or len(self.label) > MAX_LABEL_LENGTH:
            raise InvalidValueError(f"reason label must be 1 to {MAX_LABEL_LENGTH} characters")
        if not math.isfinite(self.contribution):
            raise InvalidValueError("contribution must be a finite number")


@dataclass(frozen=True, slots=True, kw_only=True)
class RiskScore:
    """The model's 0-1 score for a candidate, with its level and reasons (largest effect first)."""

    candidate_id: CandidateId
    value: float
    level: RiskLevel
    reasons: tuple[ScoreReason, ...]
    model_version: str
    scored_at: datetime

    def __post_init__(self) -> None:
        require_ratio(self.value, field_name="value")
        if not self.model_version.strip():
            raise InvalidValueError("model version must not be empty")
        require_utc(self.scored_at, field_name="scored_at")
