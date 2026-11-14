import math
from dataclasses import dataclass
from enum import StrEnum

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_ratio
from phishing_radar.scoring.models.risk_score import ScoreReason


class ContributionScale(StrEnum):
    """What a breakdown's values add up in."""

    LOG_ODDS = "log_odds"
    SCORE_POINTS = "score_points"


@dataclass(frozen=True, slots=True, kw_only=True)
class NameSpan:
    """The characters ``start`` to ``end`` (end excluded) of a name's readable form that ``feature`` is about.

    Positions count Unicode code points in ``DomainName.unicode_form``, before any defanging.
    """

    feature: str
    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise InvalidValueError(f"a name span needs 0 <= start < end, not {self.start}..{self.end}")


@dataclass(frozen=True, slots=True, kw_only=True)
class ScoreBreakdown:
    """How a model reached one name's score."""

    model_version: str
    scale: ContributionScale
    base_value: float
    reasons: tuple[ScoreReason, ...]
    raw_value: float
    uncalibrated_score: float
    score: float
    spans: tuple[NameSpan, ...]

    def __post_init__(self) -> None:
        if not self.model_version.strip():
            raise InvalidValueError("a score breakdown needs a model version")
        if not math.isfinite(self.base_value) or not math.isfinite(self.raw_value):
            raise InvalidValueError("a score breakdown's base and raw values must be finite")
        require_ratio(self.uncalibrated_score, field_name="uncalibrated_score")
        require_ratio(self.score, field_name="score")
        features = [reason.feature for reason in self.reasons]
        if len(set(features)) != len(features):
            raise InvalidValueError("a score breakdown lists each feature once")
        if any(span.feature not in features for span in self.spans):
            raise InvalidValueError("every span must belong to a feature in the breakdown")
