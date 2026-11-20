import math
from dataclasses import dataclass
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError

MAX_MARGIN: Final = 2.0


@dataclass(frozen=True, slots=True, kw_only=True)
class MatchThresholds:
    """When a screenshot counts as looking like its closest brand, or like a default page."""

    min_similarity: float
    min_margin_over_unbranded: float
    min_margin_over_next_brand: float
    min_default_page_similarity: float | None = None

    def __post_init__(self) -> None:
        if not (math.isfinite(self.min_similarity) and 0.0 <= self.min_similarity <= 1.0):
            raise InvalidValueError(f"min_similarity must be from 0 to 1, got {self.min_similarity!r}")
        cut_off = self.min_default_page_similarity
        if cut_off is not None and not (math.isfinite(cut_off) and 0.0 <= cut_off <= 1.0):
            raise InvalidValueError(f"min_default_page_similarity must be from 0 to 1, got {cut_off!r}")
        for name, margin in (
            ("min_margin_over_unbranded", self.min_margin_over_unbranded),
            ("min_margin_over_next_brand", self.min_margin_over_next_brand),
        ):
            if not (math.isfinite(margin) and 0.0 <= margin <= MAX_MARGIN):
                raise InvalidValueError(f"{name} must be from 0 to {MAX_MARGIN}, got {margin!r}")
